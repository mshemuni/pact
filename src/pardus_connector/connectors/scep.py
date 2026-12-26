"""EAP-TLS with a machine certificate that pardus-connector requests from a SCEP server (todo.md 1.6, #121).

SCEP is an older standard way to request certificates, which many network
devices use, and which AD CS speaks too (NDES). The PC needs no domain. The
first certificate is requested with a password, often called challenge
password. It stays on the PC so that it can get a new certificate by itself even
after the old one has expired (Q98), if the server takes it again.
"""

from collections.abc import Mapping

from pardus_connector.certificates import holds_certificate
from pardus_connector.connectors.base import Field, Problem
from pardus_connector.connectors.ca import ISSUER_FIELD, REQUEST_FIELDS, ca_problems
from pardus_connector.connectors.enrolled import DNS_NAME_FIELD, IDENTITY_FIELD, RequestedCertificate, dns_name_problems
from pardus_connector.connectors.server import SERVER_FIELDS, server_save_problems
from pardus_connector.connectors.utils import FieldKind
from pardus_connector.enrollment import ScepSettings, ScepSource
from pardus_connector.enrollment.machine import MachineCertificate
from pardus_connector.enrollment.utils import Checker
from pardus_connector.i18n import N_
from pardus_connector.passwords import StoredPassword


class ScepCertificate(RequestedCertificate):
    """A machine certificate from a SCEP server.

    Profiles with the same server and DNS name share one certificate and the password.
    """

    name = "scep-certificate"
    label = N_("Certificate from a SCEP server")
    fields = (
        Field(
            "scep_url",
            FieldKind.TEXT,
            N_("SCEP server"),
            help=N_("The server's web address, such as http://ca.example.org/certsrv/mscep/mscep.dll."),
        ),
        ISSUER_FIELD,
        Field(
            "password",
            FieldKind.TEXT,
            N_("Password at the SCEP server"),
            help=N_(
                "Also called challenge password. Leave it empty if the server needs none. It stays on this PC, readable "
                "only by root, to request a new certificate once the old one has expired."
            ),
            required=False,
            secret=True,
        ),
        Field(
            "scep_cert",
            FieldKind.FILE,
            N_("SCEP server's own certificate"),
            help=N_("In PEM or DER. Only needed if pardus-connector says that the issuing CA doesn't vouch for the server."),
            required=False,
        ),
        DNS_NAME_FIELD,
        IDENTITY_FIELD,
        *REQUEST_FIELDS,
        *SERVER_FIELDS,
    )

    def validate(self, settings: Mapping[str, object]) -> list[Problem]:
        problems = super().validate(settings)
        taken, values = {p.field for p in problems}, self.with_defaults(settings)
        given = {name for name, value in values.items() if name not in taken and value is not None}
        if "scep_url" in given and not Checker.is_web_address(values["scep_url"]):
            example = {"example": "http://ca.example.org/scep"}
            problems.append(Problem("scep_url", N_("must be a web address, such as {example}"), example))
        if "password" in given and not Checker.is_pki_text(values["password"]):
            problems.append(self.problem("password", N_("can't have both ' and \" in it")))
        if "scep_cert" in given and not holds_certificate(values["scep_cert"]):
            problems.append(Problem("scep_cert", N_("not a certificate: use PEM or DER")))
        return problems + dns_name_problems(values, taken) + ca_problems(values, taken)

    def save_problems(self, settings: Mapping[str, object]) -> list[Problem]:
        return server_save_problems(settings)

    def own_password(self, settings: Mapping[str, object]) -> StoredPassword:
        # Also asked for settings that are wrong. Then it is one that doesn't exist.
        values = self.with_defaults(settings)
        return ScepSource.password_of(str(values["scep_url"] or ""), str(values["dns_name"] or ""))

    def source(self, settings: Mapping[str, object]) -> ScepSource:
        values = self.with_defaults(settings)
        return ScepSource(ScepSettings(
            url=str(values["scep_url"]),
            issuer=values["issuer"],  # type: ignore[arg-type]
            server_certificate=values["scep_cert"],  # type: ignore[arg-type]
            dns_name=str(values["dns_name"] or ""),
            key_size=values["key_size"],  # type: ignore[arg-type]
        ))  # fmt: skip

    def certificate(self, settings: Mapping[str, object]) -> MachineCertificate:
        return MachineCertificate(self.source(settings), str(self.with_defaults(settings)["dns_name"] or "").lower())
