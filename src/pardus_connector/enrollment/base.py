"""The base class of every enrollment source, and the steps of a request (todo.md 1.6).

A source knows one way to ask a CA for a certificate: AD CS, EST or SCEP.
``enroll()`` is the same for all of them. It makes the key and keeps
it in the certificate store (``begin()``), asks the CA, and decides from its
answer what becomes of the request (``settle()``):

- issued: the certificate goes to the store's checks;
- refused: the request is over;
- waiting for approval: the CA's number for the request is kept, or the request
  itself where a CA gives none, and the next ``enroll()`` asks about it instead
  of requesting another;
- unclear: the request stays pending, so no other is made until an
  administrator has looked into it.

The CA must never issue two certificates for one need. So a request ends without
a certificate only if it surely never left this machine, or the CA refused it.

A user's certificate takes the same steps, but only a program in the user's
session can ask the CA for it. So the daemon calls ``begin()`` and ``settle()``
itself (``pardus_connector.enrollment.user``).
"""

import logging
from abc import ABC, abstractmethod
from contextlib import AbstractContextManager
from dataclasses import dataclass, field
from pathlib import Path
from typing import ClassVar

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from pardus_connector.certificate_store import CertificateStore, Enrollment
from pardus_connector.certificates import load_issuers
from pardus_connector.enrollment import utils
from pardus_connector.enrollment.utils import Checker, Outcome
from pardus_connector.errors import (
    CertificateOutcomeUnknown,
    CertificateRequestPending,
    CertificateRequestRefused,
    CertificateRequestWaiting,
    CertificateRequestWaitingUnnumbered,
    EnrollmentFailed,
)

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class Answer:
    """A CA's answer to a request."""

    outcome: Outcome
    certificate: bytes = field(default=b"", repr=False)  # PEM or DER, if it was issued
    request_id: str = ""  # the CA's number for the request, if it gave one
    reason: str = ""  # why it was refused or is unclear, in the CA's words


class Connection(ABC):
    """A source that is ready to be asked."""

    @abstractmethod
    def check(self) -> None:
        """Raise a ``PardusConnectorError`` if a certificate requested now couldn't be used."""

    @abstractmethod
    def request(self, csr: bytes, key: Path | None) -> Answer:
        """Request a certificate. ``csr`` is a DER certificate request.

        ``key`` is the file with the key it was made with, for SCEP. A program in a
        user's session has ``None``, as the daemon keeps the key.

        Raises ``EnrollmentFailed`` only if the request surely never reached the
        CA. When in doubt, the answer is ``UNCLEAR``.
        """

    @abstractmethod
    def ask_again(self, pending: Enrollment) -> Answer:
        """Ask what became of a request that was waiting for approval. This never makes a new request.

        Raises ``EnrollmentFailed`` if there is no answer. ``REFUSED`` means that
        the request was refused, not that asking about it was.
        """


class EnrollmentSource(ABC):
    """One CA, and how to ask it for a certificate."""

    issuer: Path  # the file with the issuing CA's certificate
    key_size: int  # of the RSA keys, in bits
    # Whether the CA gives a request that has to wait a number. Otherwise the same request is sent again.
    gives_numbers: ClassVar[bool] = True

    @property
    @abstractmethod
    def name(self) -> str:
        """The CA, for people and for the store's records. It differs for every CA."""

    @abstractmethod
    def dns_name(self) -> str:
        """The machine's full name, which the certificate must have. Needs no network."""

    @abstractmethod
    def connect(self, current: Enrollment | None = None) -> AbstractContextManager[Connection]:
        """Log in. Whatever that needs, such as a ticket, is gone after the ``with`` block.

        ``current`` is the certificate in use, for a CA that takes it as the login.
        """

    def build_request(self, key: rsa.RSAPrivateKey, name: str, current: Enrollment | None) -> bytes:
        """A DER certificate request that asks for nothing but the machine's or the user's name.

        The CA takes the names from its own directory. Asking for more, such as
        a DNS name, is what misconfigured templates are abused for (ESC1).
        """
        return sign_request(key, common_name(name))

    def enroll(self, store: CertificateStore) -> Enrollment:
        """Get a new certificate and switch the store to it, or go on with the request that is pending.

        Whatever is raised, the certificate in use stays the same. After
        ``CertificateRequestWaiting``, call it again later.
        """
        pending = store.pending()
        if pending is not None:
            if pending.source != self.name or not (pending.received or pending.waiting):
                raise CertificateRequestPending(source=pending.source, requested=pending.requested)
            if pending.received:
                return store.finish(None, self.issuer, self.dns_name())
            with self.connect(store.current()) as connection:
                answer = connection.ask_again(pending)
                if answer.outcome is Outcome.UNCLEAR:
                    # Asking again is safe, and the CA still knows the request.
                    raise EnrollmentFailed(source=self.name, reason=answer.reason)
                return self.settle(store, answer, self.dns_name())

        load_issuers(self.issuer)  # without it, a new certificate couldn't be checked
        dns_name = self.dns_name()
        with self.connect(store.current()) as connection:
            connection.check()
            csr = self.begin(store, dns_name)
            key = store.pending().private_key  # type: ignore[union-attr]
            try:
                answer = connection.request(csr, key)
            except EnrollmentFailed:
                store.cancel()
                raise
            # Before logging out, so that nothing that fails then can lose the answer.
            return self.settle(store, answer, dns_name)

    def refusal(self, reason: str) -> CertificateRequestRefused:
        """The error for a request that the CA refused, with ``reason`` in the CA's words."""
        return CertificateRequestRefused(source=self.name, reason=reason)

    def begin(self, store: CertificateStore, name: str) -> bytes:
        """Make a key, and note in the store that a certificate is requested with it. Return the request, in DER.

        ``name`` is whom the certificate is for: the machine's full name, or a
        user's principal name.
        """
        key = rsa.generate_private_key(public_exponent=65537, key_size=self.key_size)
        csr = self.build_request(key, name, store.current())
        user_name = name if Checker.is_principal_name(name) else ""
        store.begin(self.name, key, user_name, request=b"" if self.gives_numbers else csr)
        return csr

    def settle(self, store: CertificateStore, answer: Answer, name: str) -> Enrollment:
        """Do with the pending request what the CA's answer calls for. The certificate must be for ``name``."""
        if answer.outcome is Outcome.ISSUED:
            return store.finish(answer.certificate, self.issuer, name)
        if answer.outcome is Outcome.REFUSED:
            store.cancel()
            raise self.refusal(answer.reason)
        if answer.outcome is Outcome.WAITING and answer.request_id:
            store.wait(answer.request_id)
            raise CertificateRequestWaiting(source=self.name, request=answer.request_id)
        if answer.outcome is Outcome.WAITING and not self.gives_numbers:
            store.wait()
            raise CertificateRequestWaitingUnnumbered(source=self.name)
        log.error(
            "it isn't known what became of the certificate request to %s (its number there: %s): %s",
            self.name, answer.request_id or "?", answer.reason,
        )  # fmt: skip
        raise CertificateOutcomeUnknown(source=self.name, reason=answer.reason)


def common_name(name: str) -> x509.Name:
    """A subject with nothing but this name, or an empty one if it is too long for that."""
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)] if len(name) <= utils.COMMON_NAME_MAX else [])


def sign_request(
    key: rsa.RSAPrivateKey, subject: x509.Name, names: x509.SubjectAlternativeName | None = None, critical: bool = False
) -> bytes:
    """A DER certificate request for ``subject``, and for other names if there are any."""
    builder = x509.CertificateSigningRequestBuilder().subject_name(subject)
    if names is not None:
        builder = builder.add_extension(names, critical)
    return builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)
