"""Single sign-on for the machine: EAP-TLS with a certificate pardus-connector requests and renews itself (todo.md 1.6).

It asks for the CA's settings instead of certificate files. The certificate is
requested when a profile is applied and there is none yet. From then on, the
daemon's daily run renews it (``pardus_connector.daemon.service``).
"""

from collections.abc import Mapping

from pardus_connector.certificate_store import Enrollment
from pardus_connector.certificates import load_issuers
from pardus_connector.connectors.base import Connector, EapSettings, Field, Problem
from pardus_connector.connectors.certificate import Certificate
from pardus_connector.connectors.server import SERVER_FIELDS, server_problems
from pardus_connector.connectors.utils import FieldKind, Scope
from pardus_connector.enrollment import AdcsSettings, AdcsSource, EnrollmentSource
from pardus_connector.enrollment.machine import MachineCertificate
from pardus_connector.enrollment.utils import KEY_SIZE, KEY_SIZE_MAX, KEY_SIZE_MIN, RENEW_AT, Checker
from pardus_connector.errors import IssuerUnreadable, NoCertificate
from pardus_connector.i18n import N_


class EnrolledCertificateSSO(Certificate):
    """A machine certificate from Active Directory Certificate Services.

    Profiles with the same CA and template share one certificate, whatever
    their other settings are.
    """

    name = "enrolled-certificate"
    label = N_("Certificate requested by pardus-connector")
    scopes = frozenset({Scope.MACHINE})
    fields = (
        Field(
            "ca_host",
            FieldKind.TEXT,
            N_("CA host"),
            help=N_("The host name of the server that issues the certificate, such as ca1.example.org."),
        ),
        Field(
            "ca_name",
            FieldKind.TEXT,
            N_("CA name"),
            help=N_("The CA's own name, as Active Directory Certificate Services shows it."),
        ),
        Field(
            "template",
            FieldKind.TEXT,
            N_("Certificate template"),
            help=N_("The template's name, not its display name. It must allow client authentication."),
        ),
        Field(
            "controller",
            FieldKind.TEXT,
            N_("Domain controller"),
            help=N_("The host name of a domain controller, such as dc1.example.org."),
        ),
        Field(
            "issuer",
            FieldKind.FILE,
            N_("Issuing CA's certificate"),
            help=N_("The certificate of the CA that issues the machine's certificate, in PEM or DER."),
        ),
        Field(
            "identity",
            FieldKind.TEXT,
            N_("Identity"),
            help=N_("The name to log in with. Leave it empty for host/ and the machine's full name."),
            required=False,
        ),
        Field(
            "key_size",
            FieldKind.NUMBER,
            N_("Key size"),
            help=N_("The size of the RSA key, in bits."),
            required=False,
            default=KEY_SIZE,
        ),
        Field(
            "renew_at",
            FieldKind.NUMBER,
            N_("Renew after"),
            help=N_(
                "The share of the certificate's lifetime, in percent, after which it is renewed. "
                "More than 0 and less than 100; decimals are allowed."
            ),
            required=False,
            default=RENEW_AT,
        ),
        *SERVER_FIELDS,
    )

    def validate(self, settings: Mapping[str, object]) -> list[Problem]:
        # Not Certificate's own checks: there are no certificate files to look at yet.
        problems = Connector.validate(self, settings) + server_problems(settings)
        if "renew_days" in settings:  # replaced by renew_at (#75)
            problems = [p for p in problems if p.field != "renew_days"]
            problems.append(self.problem("renew_days", N_("is no longer a setting: use {name} instead"), name="renew_at"))
        taken = {p.field for p in problems}
        values = self.with_defaults(settings)
        for name in ("ca_host", "controller"):
            if name not in taken and not Checker.is_host_name(values[name]):
                problems.append(self.problem(name, N_("must be a host name, such as {example}"), example="ca1.example.org"))
        for name in ("ca_name", "template"):
            if name not in taken and not Checker.is_ca_text(values[name]):
                problems.append(self.problem(name, N_("must be one line, without spaces at its start or end")))
        if "key_size" not in taken and not Checker.is_key_size(values["key_size"]):
            problems.append(
                self.problem(
                    "key_size", N_("must be {min} to {max}, and a multiple of 8"), min=KEY_SIZE_MIN, max=KEY_SIZE_MAX
                )
            )
        if "renew_at" not in taken and not Checker.is_renew_at(values["renew_at"]):
            problems.append(self.problem("renew_at", N_("must be more than 0 and less than 100")))
        if "issuer" not in taken:
            try:
                load_issuers(values["issuer"])  # type: ignore[arg-type]
            except IssuerUnreadable:
                problems.append(self.problem("issuer", N_("not a certificate: use PEM or DER")))
        return problems

    def source(self, settings: Mapping[str, object]) -> EnrollmentSource:
        """The CA that the settings name. SCEP and EST would be other sources."""
        values = self.with_defaults(settings)
        names = ("controller", "ca_host", "ca_name", "template", "issuer", "key_size")
        return AdcsSource(AdcsSettings(**{name: values[name] for name in names}))  # type: ignore[arg-type]

    def certificate(self, settings: Mapping[str, object]) -> MachineCertificate:
        """The certificate that a profile with these settings uses. Needs settings that ``validate`` accepted."""
        return MachineCertificate(self.source(settings), str(self.with_defaults(settings)["template"]))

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
        current = enrollment
        values = self.with_defaults(settings)
        return self._eap(
            values
            | {
                "identity": values["identity"] or f"host/{current.dns_name}",
                # In the certificate's own directory, so the path changes with each renewal and the backend sees it.
                "client_cert": current.certificate,
                "private_key": current.private_key,
                "private_key_password": None,
            }
        )
