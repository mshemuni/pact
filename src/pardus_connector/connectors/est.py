"""EAP-TLS with a machine certificate that pardus-connector requests from an EST server (todo.md 1.6, #120).

EST is a standard way to request certificates, mostly from CAs other than AD
CS. The PC needs no domain. The first certificate is requested with a user name
and a password, which stays on the PC so that it can get a new one by itself
even after the old one has expired (Q98).
"""

from collections.abc import Mapping

from pardus_connector.certificates import holds_certificate
from pardus_connector.connectors.base import Field, Problem
from pardus_connector.connectors.ca import CA_FIELDS, REQUEST_FIELDS, ca_problems
from pardus_connector.connectors.enrolled import IDENTITY_FIELD, RequestedCertificate
from pardus_connector.connectors.server import SERVER_FIELDS, server_save_problems
from pardus_connector.connectors.utils import FieldKind
from pardus_connector.enrollment import EstSettings, EstSource
from pardus_connector.enrollment.machine import MachineCertificate
from pardus_connector.enrollment.utils import Checker
from pardus_connector.i18n import N_
from pardus_connector.passwords import StoredPassword

ISSUER_FIELD = next(field for field in CA_FIELDS if field.name == "issuer")


class EstCertificate(RequestedCertificate):
    """A machine certificate from an EST server.

    Profiles with the same server, label and DNS name share one certificate,
    and those with the same server, label and user name share the password.
    """

    name = "est-certificate"
    label = N_("Certificate from an EST server")
    fields = (
        Field(
            "est_server",
            FieldKind.TEXT,
            N_("EST server"),
            help=N_("The server's host name, such as est.example.org, or est.example.org:8443 if its port isn't 443."),
        ),
        Field(
            "est_label",
            FieldKind.TEXT,
            N_("EST label"),
            help=N_("An extra part of the server's address, if it has one: machines in /.well-known/est/machines."),
            required=False,
        ),
        Field(
            "est_ca",
            FieldKind.FILE,
            N_("EST server's CA certificate"),
            help=N_("The certificate of the authority that signed the EST server's own certificate, in PEM or DER."),
        ),
        ISSUER_FIELD,
        Field(
            "est_user",
            FieldKind.TEXT,
            N_("Username at the EST server"),
            help=N_("The name to request the first certificate with."),
        ),
        Field(
            "password",
            FieldKind.TEXT,
            N_("Password at the EST server"),
            help=N_("It stays on this PC, readable only by root, to request a new certificate once the old one has expired."),
            required=False,  # a stored profile works without it, so only save_problems() asks for it
            secret=True,
        ),
        Field(
            "dns_name",
            FieldKind.TEXT,
            N_("DNS name"),
            help=N_("The machine's name in the certificate. Leave it empty for the machine's full name."),
            required=False,
        ),
        IDENTITY_FIELD,
        *REQUEST_FIELDS,
        *SERVER_FIELDS,
    )

    def validate(self, settings: Mapping[str, object]) -> list[Problem]:
        problems = super().validate(settings)
        taken, values = {p.field for p in problems}, self.with_defaults(settings)
        given = {name for name, value in values.items() if name not in taken and value is not None}
        if "est_server" in given and not Checker.is_server(values["est_server"]):
            example = {"example": "est.example.org"}
            problems.append(Problem("est_server", N_("must be a host name, such as {example}"), example))
        if "est_label" in given and not Checker.is_est_label(values["est_label"]):
            problems.append(self.problem("est_label", N_("must be one part of a web address, such as machines")))
        if "est_ca" in given and not holds_certificate(values["est_ca"]):
            problems.append(Problem("est_ca", N_("not a certificate: use PEM or DER")))
        if "est_user" in given and not Checker.is_user_of_server(values["est_user"]):
            problems.append(self.problem("est_user", N_("must be one line, without a colon or spaces at its start or end")))
        if "dns_name" in given and not Checker.is_host_name(values["dns_name"]):
            problems.append(Problem("dns_name", N_("must be a host name, such as {example}"), {"example": "pc1.example.org"}))
        return problems + ca_problems(values, taken)

    def save_problems(self, settings: Mapping[str, object]) -> list[Problem]:
        missing = self.is_missing(settings.get("password"))
        return ([Problem("password", N_("required"))] if missing else []) + server_save_problems(settings)

    def own_password(self, settings: Mapping[str, object]) -> StoredPassword:
        # Also asked for settings that are wrong. Then it is one that doesn't exist.
        values = self.with_defaults(settings)
        server, label, user = (str(values[name] or "") for name in ("est_server", "est_label", "est_user"))
        return StoredPassword(EstSettings.name_of(server, label), user)

    def source(self, settings: Mapping[str, object]) -> EstSource:
        values = self.with_defaults(settings)
        return EstSource(EstSettings(
            server=str(values["est_server"]),
            ca=values["est_ca"],  # type: ignore[arg-type]
            issuer=values["issuer"],  # type: ignore[arg-type]
            user=str(values["est_user"]),
            label=str(values["est_label"] or ""),
            dns_name=str(values["dns_name"] or ""),
            key_size=values["key_size"],  # type: ignore[arg-type]
        ))  # fmt: skip

    def certificate(self, settings: Mapping[str, object]) -> MachineCertificate:
        return MachineCertificate(self.source(settings), str(self.with_defaults(settings)["dns_name"] or "").lower())
