import json
import logging
import multiprocessing
import os
import stat
import subprocess
import sys
import threading
from datetime import UTC, datetime, timedelta

import pytest
from conftest import DER, PEM, Authority
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import ExtendedKeyUsageOID

from pardus_connector import utils
from pardus_connector.certificate_store import CertificateStore, empty_trash
from pardus_connector.certificates import Part, check_enrolled_certificate, load_issuers
from pardus_connector.errors import (
    CertificateRejected,
    CertificateRequestPending,
    CertificateUnreadable,
    IssuerUnreadable,
    NoCertificateRequest,
)

FQDN = "pc1.example.org"
SOURCE = "ca1.example.org"


@pytest.fixture
def store(tmp_path):
    return CertificateStore(tmp_path / "certificates")


@pytest.fixture
def enroll(pki, ca, store):
    """Request a certificate and finish the request."""

    def run(**options):
        key = pki.key()
        store.begin(SOURCE, key)
        return store.finish(ca.issue(key, **options).public_bytes(PEM), ca.file, FQDN)

    return run


def serial(certificate):
    return f"{certificate.serial_number:X}"


# --- a request that succeeds ---------------------------------------------------------------


def test_default_directory():
    assert str(utils.CERTIFICATES_DIR) == "/var/lib/pardus-connector/certificates"
    assert CertificateStore().directory == utils.CERTIFICATES_DIR


def test_an_empty_store(store):
    assert (store.current(), store.previous(), store.pending(), store.rejected()) == (None, None, None, [])
    assert not store.directory.exists()  # looking changes nothing


@pytest.mark.parametrize("encoding", [PEM, DER])
def test_a_certificate_is_stored_and_used(pki, ca, store, encoding):
    key = pki.key()
    request = store.begin(SOURCE, key)
    assert store.pending() == request
    assert not request.received
    assert store.current() is None

    certificate = ca.issue(key)
    enrollment = store.finish(certificate.public_bytes(encoding), ca.file, FQDN)
    assert store.current() == enrollment
    assert store.pending() is None
    assert (enrollment.source, enrollment.serial, enrollment.reason) == (SOURCE, serial(certificate), "")
    assert datetime.now(UTC) - datetime.fromisoformat(enrollment.requested) < timedelta(minutes=1)
    assert x509.load_pem_x509_certificate(enrollment.certificate.read_bytes()) == certificate
    stored = serialization.load_pem_private_key(enrollment.private_key.read_bytes(), None)
    assert stored.private_numbers() == key.private_numbers()


def test_the_previous_certificate_is_kept(enroll, store):
    first, second, third = enroll(), enroll(), enroll()
    assert store.current() == third
    assert store.previous() == second
    assert first.certificate.is_file()
    assert first.private_key.is_file()


def test_only_the_owner_can_read_the_store(enroll, store):
    enroll()
    with pytest.raises(CertificateRejected):
        enroll(names=["other.example.org"])
    for path in [store.directory, *store.directory.rglob("*")]:
        if not path.is_symlink():
            assert stat.S_IMODE(path.stat().st_mode) == (0o700 if path.is_dir() else 0o600), path


def test_no_key_is_logged_or_kept_outside_its_file(pki, ca, store, caplog):
    caplog.set_level(logging.DEBUG)
    keys = [pki.key() for _ in range(3)]
    store.begin(SOURCE, keys[0])
    store.finish(ca.issue(keys[0]).public_bytes(PEM), ca.file, FQDN)
    store.begin(SOURCE, keys[1])
    with pytest.raises(CertificateRejected) as raised:
        store.finish(ca.issue(keys[1], names=["x"]).public_bytes(PEM), ca.file, FQDN)
    store.begin(SOURCE, keys[2])
    store.cancel()

    texts = [caplog.text, repr(raised.value), repr(store.current()), repr(store.rejected())]
    texts += [path.read_text() for path in store.directory.rglob("*") if path.is_file() and path.name != "key.pem"]
    assert caplog.records
    for key in keys:
        pem = key.private_bytes(PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
        secrets = [*pem.splitlines()[1:-1], str(key.private_numbers().private_value)]
        assert not [text for text in texts for secret in secrets if secret in text]


# --- the checks ----------------------------------------------------------------------------


def reject(pki, ca, store, certificate_of, issuer=None):
    """The reason a certificate is rejected, after checking that the one in use stayed."""
    old_key = pki.key()
    store.begin(SOURCE, old_key)
    old = store.finish(ca.issue(old_key).public_bytes(PEM), ca.file, FQDN)

    key = pki.key()
    request = store.begin(SOURCE, key)
    certificate = certificate_of(key)
    with pytest.raises(CertificateRejected) as raised:
        store.finish(certificate.public_bytes(PEM), issuer or ca.file, FQDN)

    assert store.current() == old
    assert store.pending() is None
    (aside,) = store.rejected()
    assert aside.directory.name == request.directory.name
    assert (aside.source, aside.serial) == (SOURCE, serial(certificate))
    assert aside.reason == raised.value.values["reason"]
    assert raised.value.values["serial"] == serial(certificate)
    assert x509.load_pem_x509_certificate(aside.certificate.read_bytes()) == certificate
    return aside.reason


def test_a_key_we_didnt_make(pki, ca, store):
    assert reject(pki, ca, store, lambda key: ca.issue(pki.key())) == "key: doesn't match the certificate"


def test_another_ca(pki, ca, store):
    other = Authority(pki, "Other CA")
    assert reject(pki, ca, store, other.issue) == "certificate: not issued by the expected CA"


def test_another_ca_with_the_same_name(pki, ca, store):
    impostor = Authority(pki)
    assert reject(pki, ca, store, impostor.issue) == "certificate: not issued by the expected CA"


@pytest.mark.parametrize("options", [{"ca": False}, {"days_after": -1}, {"days_before": -1}])
def test_an_issuer_that_cant_issue(pki, ca, store, options):
    issuer = Authority(pki, "Unusable CA", **options)
    assert reject(pki, ca, store, issuer.issue, issuer.file) == "certificate: not issued by the expected CA"


@pytest.mark.parametrize(
    ("names", "shown"),
    [(["pc1"], "pc1"), (["pc2.example.org", "pc1"], "pc2.example.org, pc1"), (["*.example.org"], "*.example.org"), (None, "-")],
)
def test_another_name(pki, ca, store, names, shown):
    reason = reject(pki, ca, store, lambda key: ca.issue(key, names=names))
    assert reason == f"certificate: made for {shown}, not for {FQDN}"


def test_expired(pki, ca, store):
    reason = reject(pki, ca, store, lambda key: ca.issue(key, days_before=9, days_after=-2))
    assert reason.startswith("certificate: expired on ")


def test_the_pcs_clock_may_be_a_little_behind(pki, ca, store):
    """Some CAs issue certificates that are valid from that very second (seen with Debian's estserver, #120)."""
    reason = reject(pki, ca, store, lambda key: ca.issue(key, days_before=-1.1))
    assert reason.startswith("certificate: not valid until ")
    store.begin("ca", key := pki.key())
    new = store.finish(ca.issue(key, days_before=-0.9).public_bytes(PEM), ca.file, FQDN)
    assert new == store.current()


def test_not_for_client_authentication(pki, ca, store):
    reason = reject(pki, ca, store, lambda key: ca.issue(key, usage=ExtendedKeyUsageOID.SERVER_AUTH))
    assert reason == "certificate: not made for client authentication"


def test_a_damaged_extension(pki, ca, store):
    def damaged(key):
        names = x509.UnrecognizedExtension(x509.SubjectAlternativeName.oid, b"\xff\xff")
        builder = ca._builder(x509.Name([]), key, 1, 30).add_extension(names, critical=False)
        return builder.sign(ca.key, hashes.SHA256())

    assert reject(pki, ca, store, damaged) == "certificate: a part of the certificate can't be read"


def test_the_name_may_differ_in_case_and_have_others_beside_it(enroll, store):
    assert enroll(names=["pc1", FQDN.upper()]) == store.current()


def test_one_of_several_issuers(pki, ca):
    both = pki.write("both.pem", Authority(pki, "Old CA").file.read_bytes() + ca.file.read_bytes())
    key = pki.key()
    files = pki.cert_file(ca.issue(key)), pki.key_file(key)
    assert check_enrolled_certificate(*files, load_issuers(both), FQDN) == []
    assert [f.part for f in check_enrolled_certificate(*files, [], FQDN)] == [Part.CERTIFICATE]


def test_a_der_issuer(pki, ca):
    assert load_issuers(pki.cert_file(ca.certificate, "ca.der", DER)) == [ca.certificate]


# --- requests that can't be finished yet -----------------------------------------------------


def test_an_answer_that_isnt_a_certificate_keeps_the_request(pki, ca, store):
    key = pki.key()
    request = store.begin(SOURCE, key)
    for answer in (b"", b"junk", None):
        with pytest.raises(CertificateUnreadable):
            store.finish(answer, ca.file, FQDN)
        assert store.pending() == request
    store.finish(ca.issue(key).public_bytes(PEM), ca.file, FQDN)
    assert store.current().directory == request.directory


def test_a_missing_issuer_file_doesnt_cost_the_certificate(pki, ca, store):
    key = pki.key()
    store.begin(SOURCE, key)
    certificate = ca.issue(key)
    for issuer in (pki.directory / "missing.pem", pki.write("junk.pem", b"junk")):
        with pytest.raises(IssuerUnreadable):
            store.finish(certificate.public_bytes(PEM), issuer, FQDN)
    waiting = store.pending()
    assert waiting.received
    assert waiting.serial == serial(certificate)
    assert store.finish(None, ca.file, FQDN).serial == serial(certificate)


def test_finish_and_cancel_need_a_request(ca, store):
    with pytest.raises(NoCertificateRequest):
        store.finish(b"", ca.file, FQDN)
    with pytest.raises(NoCertificateRequest):
        store.cancel()


def test_no_new_request_while_one_is_pending(pki, store):
    request = store.begin(SOURCE, pki.key())
    with pytest.raises(CertificateRequestPending) as raised:
        CertificateStore(store.directory).begin("another", pki.key())
    assert raised.value.values == {"source": SOURCE, "requested": request.requested}
    assert len(list(store.directory.glob("cert-*"))) == 1


def test_cancel_removes_the_unused_key(pki, store):
    request = store.begin(SOURCE, pki.key())
    store.cancel()
    assert store.pending() is None
    assert not request.directory.exists()
    store.begin(SOURCE, pki.key())


def test_cancel_keeps_a_certificate_that_did_arrive(pki, ca, store):
    key = pki.key()
    store.begin(SOURCE, key)
    certificate = ca.issue(key)
    with pytest.raises(IssuerUnreadable):
        store.finish(certificate.public_bytes(PEM), pki.directory / "missing.pem", FQDN)
    store.cancel()
    assert store.pending() is None
    assert store.current() is None
    assert [(r.serial, r.reason) for r in store.rejected()] == [(serial(certificate), "the request was cancelled")]


@pytest.mark.parametrize("marker", ["", "../../etc", "cert-/../x", "\xff"])
def test_a_damaged_marker_still_blocks_requests(pki, enroll, store, marker):
    current = enroll()
    (store.directory / "pending").write_text(marker, encoding="latin-1")
    with pytest.raises(CertificateRequestPending):
        store.begin(SOURCE, pki.key())
    store.cancel()
    assert store.current() == current
    store.begin(SOURCE, pki.key())


@pytest.mark.parametrize("record", [None, "", "[]", "{"])
def test_a_damaged_record_doesnt_take_the_certificate_away(enroll, store, record):
    path = enroll().directory / "record.json"
    path.unlink() if record is None else path.write_text(record)
    assert store.current().certificate.is_file()


# --- two at once ---------------------------------------------------------------------------


def test_two_requests_at_once(pki, store):
    keys = [pki.key() for _ in range(8)]
    barrier, results = threading.Barrier(len(keys)), []

    def begin(key):
        barrier.wait()
        try:
            results.append(CertificateStore(store.directory).begin(SOURCE, key))
        except CertificateRequestPending:
            results.append(None)

    threads = [threading.Thread(target=begin, args=(key,)) for key in keys]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    (request,) = [result for result in results if result]
    assert len(results) == len(keys)
    assert store.pending() == request


def test_another_process_waits_for_the_lock(pki, store):
    script = (
        "import sys; from pardus_connector.certificate_store import CertificateStore\n"
        "store = CertificateStore(sys.argv[1])\n"
        "with store._locked():\n"
        "    print('locked', flush=True); sys.stdin.read()\n"
    )
    with subprocess.Popen(
        [sys.executable, "-c", script, str(store.directory)], stdin=subprocess.PIPE, stdout=subprocess.PIPE
    ) as other:
        assert other.stdout.readline() == b"locked\n"
        thread = threading.Thread(target=store.begin, args=(SOURCE, pki.key()))
        thread.start()
        thread.join(0.2)
        assert thread.is_alive()
        other.kill()  # the lock goes with the process
        thread.join(10)
        assert not thread.is_alive()
    assert store.pending() is not None


# --- deleting a store whose certificates have expired (#130) ----------------------------------------------


@pytest.fixture
def stores(tmp_path, monkeypatch):
    """Where the stores are."""
    directory = tmp_path / "stores"
    directory.mkdir()
    monkeypatch.setattr(utils, "CERTIFICATES_DIR", directory)
    return directory


@pytest.fixture
def person(stores, enroll, store):
    """A store with two certificates, valid for 30 days."""
    enroll()
    enroll()
    store.directory.rename(stores / "alice")
    store.directory = stores / "alice"  # what enroll() uses too
    return store


NOW = datetime.now(UTC)
LATER = NOW + timedelta(days=31)


def test_a_store_is_deleted_with_every_key_once_all_has_expired(person, stores):
    assert person.expired(NOW) is None and person.delete_expired(NOW) is None and person.current()
    end = person.expired(LATER)
    assert timedelta(days=29) < end - NOW < timedelta(days=31)
    assert person.delete_expired(LATER) == end
    assert not person.directory.exists() and not list(stores.rglob("*.pem"))
    empty_trash()
    assert list(stores.iterdir()) == []


def test_one_that_is_still_valid_keeps_all(person, enroll):
    """Not only the current one counts: a network may have refused it, and the one before is in use."""
    enroll(days_after=60)
    enroll(days_after=2)
    assert person.expired(LATER) is None and person.delete_expired(LATER) is None
    assert person.expired(NOW + timedelta(days=61))


def test_a_store_stays_while_a_request_is_open(pki, person):
    person.begin(SOURCE, pki.key())
    assert person.expired(LATER) is None and person.delete_expired(LATER) is None
    person.wait("42")
    assert person.delete_expired(LATER) is None and person.pending().request_id == "42"
    person.cancel()
    assert person.delete_expired(LATER)


def test_a_store_without_a_certificate_stays(person):
    for path in person.directory.glob("cert-*/certificate.pem"):
        path.write_text("damaged")
    assert person.delete_expired(LATER) is None and person.directory.exists()
    nothing = CertificateStore(person.directory.parent / "nobody")
    assert nothing.expired(LATER) is nothing.delete_expired(LATER) is None and not nothing.directory.exists()


def test_a_request_that_waited_for_the_lock_gets_a_new_store(pki, person):
    """The lock it waited for is gone with the store, so it must not work in what was deleted."""
    results = []
    with person._locked():
        thread = threading.Thread(target=lambda: results.append(CertificateStore(person.directory).begin(SOURCE, pki.key())))
        thread.start()
        thread.join(0.2)
        assert thread.is_alive()
        os.rename(person.directory, person.directory.parent / "gone")
    thread.join(10)
    (request,) = results
    assert request.directory.parent == person.directory and person.pending() == request


def test_looking_while_a_store_is_deleted_makes_no_new_one(person):
    results = []
    with person._locked():
        thread = threading.Thread(target=lambda: results.append(CertificateStore(person.directory).pending()))
        thread.start()
        thread.join(0.2)
        assert thread.is_alive()
        os.rename(person.directory, person.directory.parent / "gone")
    thread.join(10)
    assert results == [None] and not person.directory.exists()


# --- a crash at each step ---------------------------------------------------------------------

# Other tests may leave threads behind. The forked children use none of them.
may_fork = pytest.mark.filterwarnings("ignore:.*multi-threaded, use of fork:DeprecationWarning")

STEPS = ("mkdir", "rename", "replace", "symlink", "unlink", "rmdir", "fsync")


def _stop_before(step, action):
    """Run in a child process: end it, as SIGKILL would, right before its ``step``-th change to the disk."""
    done = 0

    def counted(call):
        def run(*args, **kwargs):
            nonlocal done
            if done == step:
                os._exit(9)
            done += 1
            return call(*args, **kwargs)

        return run

    for name in STEPS:
        setattr(os, name, counted(getattr(os, name)))
    action()
    os._exit(0)


def crashes(action):
    """Run ``action`` over and over, stopping one step later each time, until it gets to its end."""
    fork = multiprocessing.get_context("fork")
    for step in range(200):
        child = fork.Process(target=_stop_before, args=(step, lambda step=step: action(step)))
        child.start()
        child.join(30)
        yield step, child.exitcode == 0
        if child.exitcode == 0:
            assert step > 3, "no step was stopped"
            return
        assert child.exitcode == 9
    raise AssertionError("the action never ended")


def copies(tmp_path, original):
    """A fresh copy of the store for each step."""

    def copy(step):
        directory = tmp_path / f"step-{step}"
        if not directory.exists():
            subprocess.run(["cp", "-a", original.directory, directory], check=True)
        return CertificateStore(directory)

    return copy


@may_fork
def test_a_crash_while_requesting(pki, ca, store, enroll, tmp_path):
    old = enroll()
    copy, key = copies(tmp_path, store), pki.key()
    for step, ended in crashes(lambda step: copy(step).begin(SOURCE, key)):
        after = copy(step)
        assert after.current().serial == old.serial
        waiting = after.pending()
        if waiting is None:
            assert not ended
            # Nothing was sent yet, so a new request may be made, and the unused key is gone.
            new = after.begin(SOURCE, key)
            assert sorted(d.name for d in after.directory.glob("cert-*")) == sorted([old.directory.name, new.directory.name])
        else:
            # The marker is there only when the request is complete, so its answer can be used.
            assert after.finish(ca.issue(key).public_bytes(PEM), ca.file, FQDN) == after.current()


@may_fork
def test_a_crash_while_switching(pki, ca, store, enroll, tmp_path):
    enroll()
    old = enroll()
    key = pki.key()
    request = store.begin(SOURCE, key)
    certificate = ca.issue(key)
    copy = copies(tmp_path, store)
    seen = set()
    for step, ended in crashes(lambda step: copy(step).finish(certificate.public_bytes(PEM), ca.file, FQDN)):
        after = copy(step)
        current = after.current()
        seen.add(current.serial)
        assert current.serial in (old.serial, serial(certificate))
        assert check_enrolled_certificate(current.certificate, current.private_key, [ca.certificate], FQDN) == []
        waiting = after.pending()
        if current.serial == old.serial:
            assert not ended
            assert waiting.directory.name == request.directory.name  # so no second certificate is requested
            answer = None if waiting.received else certificate.public_bytes(PEM)
            assert after.finish(answer, ca.file, FQDN).serial == serial(certificate)
        else:
            assert waiting is None
        assert after.current().serial == serial(certificate)
        assert after.previous().serial == old.serial
    assert seen == {old.serial, serial(certificate)}


@may_fork
def test_a_crash_while_rejecting(pki, ca, store, enroll, tmp_path):
    old = enroll()
    key = pki.key()
    store.begin(SOURCE, key)
    certificate = ca.issue(key, names=["pc1"])
    copy = copies(tmp_path, store)

    def finish(step):
        with pytest.raises(CertificateRejected):
            copy(step).finish(certificate.public_bytes(PEM), ca.file, FQDN)

    for step, ended in crashes(finish):
        after = copy(step)
        assert after.current().serial == old.serial
        waiting = after.pending()
        if waiting is not None:
            assert not ended
            with pytest.raises(CertificateRejected):
                after.finish(None if waiting.received else certificate.public_bytes(PEM), ca.file, FQDN)
        assert after.current().serial == old.serial
        assert after.pending() is None
        assert [r.serial for r in after.rejected()] == [serial(certificate)]
        assert json.loads((after.rejected()[0].directory / "record.json").read_text())["reason"]


# --- a request that waits for approval ---------------------------------------------------------


def test_the_cas_number_is_kept(pki, ca, store):
    key = pki.key()
    store.begin(SOURCE, key)
    assert not store.pending().waiting
    waiting = store.wait("42")
    assert store.pending() == waiting
    assert (waiting.waiting, waiting.request_id) == (True, "42")
    with pytest.raises(CertificateRequestPending):
        store.begin(SOURCE, pki.key())

    enrollment = store.finish(ca.issue(key).public_bytes(PEM), ca.file, FQDN)
    assert (enrollment.waiting, enrollment.request_id) == (False, "42")


def test_only_a_pending_request_can_wait(store):
    with pytest.raises(NoCertificateRequest):
        store.wait("42")


@pytest.mark.parametrize("number", [42, None, "", "4 2", "\u0664", ["42"]])
def test_a_damaged_number_isnt_used(pki, store, number):
    request = store.begin(SOURCE, pki.key())
    record = request.directory / "record.json"
    record.write_text(json.dumps(json.loads(record.read_text()) | {"request_id": number}))
    assert not store.pending().waiting


# --- certificates for users (#116) ------------------------------------------------------------------------------

UPN = "alice@example.org"


def test_a_users_certificate(pki, ca, store):
    key = pki.key()
    assert store.begin(SOURCE, key, UPN).user_name == UPN
    assert CertificateStore(store.directory).pending().user_name == UPN  # it survives a restart
    enrollment = store.finish(ca.issue(key, user="Alice@Example.org").public_bytes(PEM), ca.file, UPN)  # AD ignores the case
    assert enrollment.user_name == store.current().user_name == UPN and enrollment.dns_name == ""


@pytest.mark.parametrize(
    "options", [{"user": "bob@example.org"}, {"names": [UPN]}, {"names": ["alice.example.org"]}, {"names": None}]
)
def test_a_users_certificate_for_somebody_else(pki, ca, store, options):
    key = pki.key()
    store.begin(SOURCE, key, UPN)
    with pytest.raises(CertificateRejected):
        store.finish(ca.issue(key, **options).public_bytes(PEM), ca.file, UPN)
    assert store.current() is None


def test_a_users_certificate_isnt_a_machines(pki, ca, store):
    key = pki.key()
    store.begin(SOURCE, key)
    with pytest.raises(CertificateRejected):
        store.finish(ca.issue(key, user=UPN).public_bytes(PEM), ca.file, FQDN)


@may_fork
def test_a_crash_while_deleting(person, stores):
    """The store is there as a whole or not at all, and no key stays behind for good."""
    copy, seen = copies(stores, person), set()
    for step, _ended in crashes(lambda step: copy(step).delete_expired(LATER)):
        directory = stores / f"step-{step}"
        seen.add(directory.exists())
        if directory.exists():
            left = CertificateStore(directory)
            assert left.current().private_key.exists() and left.previous().private_key.exists()
            assert left.delete_expired(LATER)
        empty_trash()
        assert [path for path in stores.rglob("*.pem") if person.directory not in path.parents] == []
    assert seen == {True, False}
