"""The Certificate mode: EAP-TLS with a client certificate the admin or user already has (todo.md 1.2).

``pact.connectors.enrolled`` extends it with certificates that pact requests itself.
"""

from collections.abc import Mapping

from pact.certificates import Part, check_client_certificate
from pact.connectors.base import Connector, EapSettings, Field, FieldKind, Problem, Scope
from pact.connectors.server import SERVER_FIELDS, server_problems
from pact.i18n import N_

# Which setting a finding about each part is reported on.
_FIELD_OF = {
    Part.CERTIFICATE: "client_cert",
    Part.KEY: "private_key",
    Part.PASSWORD: "private_key_password",
}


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
        ),
        Field(
            "private_key",
            FieldKind.FILE,
            N_("Private key"),
            help=N_("The certificate's private key, in PEM or DER. Leave it empty when the certificate file holds the key."),
            required=False,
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
            name = _FIELD_OF[finding.part]
            if name not in taken:  # at most one problem per field (Q37)
                problems.append(Problem(name, finding.template, finding.values))
                taken.add(name)
        return problems

    def build(self, settings: Mapping[str, object], scope: Scope) -> EapSettings:
        return self._eap(self.with_defaults(settings))

    @staticmethod
    def _eap(values: Mapping[str, object]) -> EapSettings:
        """EAP-TLS with these values, which include every field of this class."""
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
        )
