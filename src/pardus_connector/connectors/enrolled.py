"""Single sign-on for the machine: EAP-TLS with a certificate pardus-connector requests and renews itself (todo.md 1.6).

These connectors ask for the CA's settings instead of certificate files. The
certificate is requested when a profile is applied and there is none yet. From
then on, the daemon's daily run renews it (``pardus_connector.daemon.service``).
``RequestedCertificate`` has what is the same for every CA. Here is the one for
AD CS; ``pardus_connector.connectors.est`` has the one for EST, and
``pardus_connector.connectors.scep`` the one for SCEP.
"""

from abc import abstractmethod
from collections.abc import Collection, Mapping

from pardus_connector.certificate_store import Enrollment
from pardus_connector.connectors.base import Connector, EapSettings, Field, Problem
from pardus_connector.connectors.ca import CA_FIELDS, REQUEST_FIELDS, address_problems, ca_problems, ca_source
from pardus_connector.connectors.certificate import Certificate, tls_settings
from pardus_connector.connectors.server import SERVER_FIELDS, server_problems, server_save_problems
from pardus_connector.connectors.utils import FieldKind, Scope
from pardus_connector.enrollment import EnrollmentSource
from pardus_connector.enrollment.machine import MachineCertificate
from pardus_connector.enrollment.utils import Checker
from pardus_connector.errors import NoCertificate
from pardus_connector.i18n import N_

IDENTITY_FIELD = Field(
    "identity",
    FieldKind.TEXT,
    N_("Identity"),
    help=N_("The name to log in with. Leave it empty for host/ and the machine's full name."),
    required=False,
)

# For a CA without a directory to take the machine's name from (#120, #121).
DNS_NAME_FIELD = Field(
    "dns_name",
    FieldKind.TEXT,
    N_("DNS name"),
    help=N_("The machine's name in the certificate. Leave it empty for the machine's full name."),
    required=False,
)


def dns_name_problems(values: Mapping[str, object], taken: Collection[str]) -> list[Problem]:
    """What is wrong with the value of ``DNS_NAME_FIELD``, unless it is in ``taken``, which has a problem already."""
    if "dns_name" in taken or values["dns_name"] is None or Checker.is_host_name(values["dns_name"]):
        return []
    return [Problem("dns_name", N_("must be a host name, such as {example}"), {"example": "pc1.example.org"})]


class RequestedCertificate(Certificate):
    """A machine certificate that pardus-connector requests itself, from any kind of CA.

    A subclass has the fields ``identity`` and ``renew_at`` and those of
    ``SERVER_FIELDS``, and says which CA it is and what is asked for there.
    """

    scopes = frozenset({Scope.MACHINE})

    @abstractmethod
    def source(self, settings: Mapping[str, object]) -> EnrollmentSource:
        """The CA that the settings name."""

    @abstractmethod
    def certificate(self, settings: Mapping[str, object]) -> MachineCertificate:
        """The certificate that a profile with these settings uses. Needs settings that ``validate`` accepted.

        Profiles with the same CA that ask it for the same share one.
        """

    def validate(self, settings: Mapping[str, object]) -> list[Problem]:
        # Not Certificate's own checks: there are no certificate files to look at yet.
        return Connector.validate(self, settings) + server_problems(settings)

    def renew_at(self, settings: Mapping[str, object]) -> float:
        """The share of the certificate's lifetime, in percent, after which this profile has it renewed."""
        return self.with_defaults(settings)["renew_at"]  # type: ignore[return-value]

    def prepare(self, settings: Mapping[str, object]) -> None:
        self.certificate(settings).get()

    def build(self, settings: Mapping[str, object], scope: Scope) -> EapSettings:
        current = self.certificate(settings).current()
        if current is None:
            raise NoCertificate
        return self.build_with(settings, current)

    def build_with(self, settings: Mapping[str, object], enrollment: Enrollment) -> EapSettings:
        """The EAP settings with a certificate other than the current one, such as the one before it (#73)."""
        values = self.with_defaults(settings)
        return tls_settings(
            values
            | {
                "identity": values["identity"] or f"host/{enrollment.dns_name}",
                # In the certificate's own directory, so the path changes with each renewal and the backend sees it.
                "client_cert": enrollment.certificate,
                "private_key": enrollment.private_key,
                "private_key_password": None,
            }
        )


class EnrolledCertificateSSO(RequestedCertificate):
    """A machine certificate from Active Directory Certificate Services.

    Profiles with the same CA and template share one certificate, whatever
    their other settings are.
    """

    name = "enrolled-certificate"
    label = N_("Certificate requested by pardus-connector")
    fields = (*CA_FIELDS, IDENTITY_FIELD, *REQUEST_FIELDS, *SERVER_FIELDS)
    from_directory = tuple(field.name for field in CA_FIELDS)

    def validate(self, settings: Mapping[str, object]) -> list[Problem]:
        problems = super().validate(settings)
        if "renew_days" in settings:  # replaced by renew_at (#75)
            problems = [p for p in problems if p.field != "renew_days"]
            problems.append(self.problem("renew_days", N_("is no longer a setting: use {name} instead"), name="renew_at"))
        return problems + ca_problems(self.with_defaults(settings), {p.field for p in problems})

    def save_problems(self, settings: Mapping[str, object]) -> list[Problem]:
        return address_problems(self.with_defaults(settings)) + server_save_problems(settings)

    def source(self, settings: Mapping[str, object]) -> EnrollmentSource:
        return ca_source(self.with_defaults(settings))

    def certificate(self, settings: Mapping[str, object]) -> MachineCertificate:
        return MachineCertificate(self.source(settings), str(self.with_defaults(settings)["template"]))
