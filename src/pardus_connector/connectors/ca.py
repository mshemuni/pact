"""Requesting a certificate: the settings that every connector which does so shares (todo.md 1.6, #63, #116).

They name the CA and what to ask it for. ``EnrolledCertificateSSO`` requests
the machine's certificate with them, and ``DomainLoginSSO`` one for each user.
"""

from collections.abc import Collection, Mapping

from pardus_connector.certificates import load_issuers
from pardus_connector.connectors.base import Field, Problem
from pardus_connector.connectors.utils import FieldKind
from pardus_connector.enrollment import AdcsSettings, AdcsSource, EnrollmentSource
from pardus_connector.enrollment.utils import KEY_SIZE, KEY_SIZE_MAX, KEY_SIZE_MIN, RENEW_AT, Checker
from pardus_connector.errors import IssuerUnreadable
from pardus_connector.i18n import N_

# The CA, and what it is asked for. All of them are needed.
CA_FIELDS = (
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
        help=N_("The CA's own certificate, in PEM or DER."),
    ),
)

# How the certificate is requested and renewed. Each has a default.
REQUEST_FIELDS = (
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
)


def ca_problems(values: Mapping[str, object], taken: Collection[str]) -> list[Problem]:
    """What is wrong with the values of these fields, leaving out the fields in ``taken``, which have a problem already.

    ``values`` has every field, with its default where nothing was given. One
    without a value is left out too: whether it is needed is up to the
    connector. The texts are pardus-connector's own, whichever connector uses them.
    """
    problems = []
    given = {f.name for f in (*CA_FIELDS, *REQUEST_FIELDS) if f.name not in taken and values[f.name] is not None}
    for name in ("ca_host", "controller"):
        if name in given and not Checker.is_host_name(values[name]):
            problems.append(Problem(name, N_("must be a host name, such as {example}"), {"example": "ca1.example.org"}))
    for name in ("ca_name", "template"):
        if name in given and not Checker.is_ca_text(values[name]):
            problems.append(Problem(name, N_("must be one line, without spaces at its start or end")))
    if "key_size" in given and not Checker.is_key_size(values["key_size"]):
        limits = {"min": KEY_SIZE_MIN, "max": KEY_SIZE_MAX}
        problems.append(Problem("key_size", N_("must be {min} to {max}, and a multiple of 8"), limits))
    if "renew_at" in given and not Checker.is_renew_at(values["renew_at"]):
        problems.append(Problem("renew_at", N_("must be more than 0 and less than 100")))
    if "issuer" in given:
        try:
            load_issuers(values["issuer"])  # type: ignore[arg-type]
        except IssuerUnreadable:
            problems.append(Problem("issuer", N_("not a certificate: use PEM or DER")))
    return problems


def address_problems(values: Mapping[str, object]) -> list[Problem]:
    """A problem for each of the two hosts that is an IP address, for ``Connector.save_problems`` (#128).

    Kerberos has no ticket for the address of a CA's host. For a domain
    controller's it finds one only where reverse DNS gives the name, so
    stored profiles may work with it.
    """
    template = N_("must be a name, not an IP address: pardus-connector logs in there with Kerberos, which goes by names")
    return [Problem(name, template) for name in ("ca_host", "controller") if Checker.is_ip_address(values[name])]


def ca_source(values: Mapping[str, object]) -> EnrollmentSource:
    """The CA that these settings name. SCEP and EST would be other sources."""
    names = ("controller", "ca_host", "ca_name", "template", "issuer", "key_size")
    return AdcsSource(AdcsSettings(**{name: values[name] for name in names}))  # type: ignore[arg-type]
