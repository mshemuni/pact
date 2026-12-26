"""The Certificate mode: EAP-TLS with a client certificate the admin or user already has (todo.md 1.2).

``pardus_connector.connectors.enrolled`` extends it with certificates that pardus-connector requests itself.
"""

from collections.abc import Mapping

from pardus_connector.certificates import check_client_certificate
from pardus_connector.connectors import utils
from pardus_connector.connectors.base import Connector, EapSettings, Field, Problem
from pardus_connector.connectors.server import SERVER_FIELDS, server_problems, server_save_problems
from pardus_connector.connectors.utils import FieldKind, Scope
from pardus_connector.i18n import N_


def tls_settings(values: Mapping[str, object], person: str | None = None) -> EapSettings:
    """EAP-TLS with these values, which include every field of ``Certificate``. ``person`` is whose login it is for."""
    return EapSettings(
        method="tls",
        identity=values["identity"],
        client_cert=values["client_cert"],
        # NetworkManager takes a file that holds both, e.g. PKCS#12, as the key too.
        private_key=values["private_key"] or values["client_cert"],
        private_key_password=values["private_key_password"],
        ca_cert=values["ca_cert"],
        server_name=values["server_name"],
        check_server=values["check_server"],
        person=person,
    )


class Certificate(Connector):
    """A client certificate and its private key, for machine and user auth.

    The certificate is PEM or DER with its key in a separate file or in the
    same PEM file, or a PKCS#12 file holding both. ``validate()`` reads them
    and checks that the key matches, that the certificate is valid today and
    that it allows client authentication.
    """

    name = "certificate"
    label = N_("Certificate")
    scopes = frozenset({Scope.MACHINE, Scope.USER})
    fields = (
        Field(
            "identity",
            FieldKind.TEXT,
            N_("Identity"),
            help=N_(
                "The name the certificate is used with, such as host/pc1.example.org for a machine "
                "or user@example.org for a user."
            ),
        ),
        Field(
            "client_cert",
            FieldKind.FILE,
            N_("Client certificate"),
            help=N_(
                "A PEM or DER certificate, or a PKCS#12 file (.p12, .pfx) that holds the certificate "
                "and its key."
            ),
            private=True,  # a PKCS#12 file holds the key too
        ),
        Field(
            "private_key",
            FieldKind.FILE,
            N_("Private key"),
            help=N_("The certificate's private key, in PEM or DER. Leave it empty when the certificate file holds the key."),
            required=False,
            private=True,
        ),
        Field(
            "private_key_password",
            FieldKind.TEXT,
            N_("Key password"),
            help=N_("The password of an encrypted private key or PKCS#12 file. Leave it empty if there is none."),
            required=False,
            secret=True,
        ),
        *SERVER_FIELDS,
    )

    def validate(self, settings: Mapping[str, object]) -> list[Problem]:
        problems = super().validate(settings) + server_problems(settings)
        taken = {p.field for p in problems}
        # Read the files only when the settings they need passed the base checks.
        if {"client_cert", "private_key", "private_key_password"} & taken:
            return problems
        values = self.with_defaults(settings)
        findings = check_client_certificate(values["client_cert"], values["private_key"], values["private_key_password"])
        for finding in findings:
            name = utils.FIELD_OF_PART[finding.part]
            if name not in taken:  # at most one problem per field (Q37)
                problems.append(Problem(name, finding.template, finding.values))
                taken.add(name)
        return problems

    def save_problems(self, settings: Mapping[str, object]) -> list[Problem]:
        return server_save_problems(settings)

    def build(self, settings: Mapping[str, object], scope: Scope) -> EapSettings:
        return tls_settings(self.with_defaults(settings))
