"""The base class of every enrollment source, and the steps of a request (todo.md 1.6).

A source knows one way to ask a CA for a certificate: AD CS today, SCEP and
EST later. ``enroll()`` is the same for all of them. It makes the key, keeps it
in the certificate store, and decides from the CA's answer what becomes of the
request:

- issued: the certificate goes to the store's checks;
- refused: the request is over;
- waiting for approval: the CA's number for the request is kept, and the next
  ``enroll()`` fetches the certificate instead of requesting another;
- unclear: the request stays pending, so no other is made until an
  administrator has looked into it.

The CA must never issue two certificates for one need. So a request ends without
a certificate only if it surely never left this machine, or the CA refused it.
"""

import enum
import logging
from abc import ABC, abstractmethod
from contextlib import AbstractContextManager
from dataclasses import dataclass, field
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from pact.certificate_store import CertificateStore, Enrollment
from pact.certificates import load_issuers
from pact.enrollment import utils
from pact.errors import (
    CertificateOutcomeUnknown,
    CertificateRequestPending,
    CertificateRequestRefused,
    CertificateRequestWaiting,
    EnrollmentFailed,
)

log = logging.getLogger(__name__)


class Outcome(enum.StrEnum):
    """What a CA made of a request."""

    ISSUED = "issued"
    REFUSED = "refused"
    WAITING = "waiting"  # for a person's approval
    UNCLEAR = "unclear"  # it may have issued a certificate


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
        """Raise a ``PactError`` if a certificate requested now couldn't be used."""

    @abstractmethod
    def request(self, csr: bytes) -> Answer:
        """Request a certificate. ``csr`` is a DER certificate request.

        Raises ``EnrollmentFailed`` only if the request surely never reached the
        CA. When in doubt, the answer is ``UNCLEAR``.
        """

    @abstractmethod
    def fetch(self, request_id: str) -> Answer:
        """Ask what became of a request that was waiting for approval. This never makes a new request.

        Raises ``EnrollmentFailed`` if there is no answer. ``REFUSED`` means that
        the request was refused, not that asking about it was.
        """


class EnrollmentSource(ABC):
    """One CA, and how to ask it for this machine's certificate."""

    issuer: Path  # the file with the issuing CA's certificate
    key_size: int  # of the RSA keys, in bits

    @property
    @abstractmethod
    def name(self) -> str:
        """The CA, for people and for the store's records. It differs for every CA."""

    @abstractmethod
    def dns_name(self) -> str:
        """The machine's full name, which the certificate must have. Needs no network."""

    @abstractmethod
    def connect(self) -> AbstractContextManager[Connection]:
        """Log in. Whatever that needs, such as a ticket, is gone after the ``with`` block."""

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
            with self.connect() as connection:
                answer = connection.fetch(pending.request_id)
                if answer.outcome is Outcome.UNCLEAR:
                    # Asking again is safe, and the CA's number for the request is known.
                    raise EnrollmentFailed(source=self.name, reason=answer.reason)
                return self._settle(store, answer)

        load_issuers(self.issuer)  # without it, a new certificate couldn't be checked
        dns_name = self.dns_name()
        with self.connect() as connection:
            connection.check()
            key = rsa.generate_private_key(public_exponent=65537, key_size=self.key_size)
            csr = _build_request(key, dns_name)
            store.begin(self.name, key)
            try:
                answer = connection.request(csr)
            except EnrollmentFailed:
                store.cancel()
                raise
            # Before logging out, so that nothing that fails then can lose the answer.
            return self._settle(store, answer)

    def _settle(self, store: CertificateStore, answer: Answer) -> Enrollment:
        """Do with the pending request what the CA's answer calls for."""
        if answer.outcome is Outcome.ISSUED:
            return store.finish(answer.certificate, self.issuer, self.dns_name())
        if answer.outcome is Outcome.REFUSED:
            store.cancel()
            raise CertificateRequestRefused(source=self.name, reason=answer.reason)
        if answer.outcome is Outcome.WAITING and answer.request_id:
            store.wait(answer.request_id)
            raise CertificateRequestWaiting(source=self.name, request=answer.request_id)
        log.error(
            "it isn't known what became of the certificate request to %s (its number there: %s): %s",
            self.name, answer.request_id or "?", answer.reason,
        )  # fmt: skip
        raise CertificateOutcomeUnknown(source=self.name, reason=answer.reason)


def _build_request(key: rsa.RSAPrivateKey, dns_name: str) -> bytes:
    """A DER certificate request that asks for nothing but the machine's name.

    A CA for machines takes the names from its own directory. Asking for more,
    such as a DNS name, is what misconfigured templates are abused for (ESC1).
    """
    names = [x509.NameAttribute(NameOID.COMMON_NAME, dns_name)] if len(dns_name) <= utils.COMMON_NAME_MAX else []
    builder = x509.CertificateSigningRequestBuilder().subject_name(x509.Name(names))
    return builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)
