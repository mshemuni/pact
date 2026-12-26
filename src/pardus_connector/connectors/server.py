"""Checking the RADIUS server's certificate: the settings every EAP connector shares (todo.md 1.5).

Without the check, a fake access point or switch can pose as the network and
capture a password. Turning it off is allowed, never the default.
"""

from collections.abc import Mapping

from pardus_connector.certificates import load_issuers
from pardus_connector.connectors.base import Connector, Field, Problem
from pardus_connector.connectors.utils import Checker, FieldKind
from pardus_connector.errors import IssuerUnreadable
from pardus_connector.i18n import N_

SERVER_FIELDS = (
    Field(
        "ca_cert",
        FieldKind.FILE,
        N_("CA certificate"),
        help=N_("The certificate of the authority that signed the RADIUS server's certificate."),
        required=False,
    ),
    Field(
        "server_name",
        FieldKind.TEXT,
        N_("Server name"),
        help=N_("The RADIUS server's name as written in its certificate, such as radius.example.org."),
        required=False,
    ),
    Field(
        "check_server",
        FieldKind.BOOLEAN,
        N_("Check the server"),
        help=N_(
            "Check the RADIUS server's certificate. Without this check, a fake access point or "
            "switch can pose as the network and capture a password."
        ),
        required=False,
        default=True,
    ),
)


def server_problems(settings: Mapping[str, object]) -> list[Problem]:
    """``ca_cert`` and ``server_name`` are required while the server is checked, each on its own field.

    Anything but an explicit "no" (``False``) keeps the check on. The texts
    are pardus-connector's own, whichever connector uses them.
    """
    if settings.get("check_server") is False:
        return []
    return [
        Problem(name, N_("required to check the RADIUS server's certificate"))
        for name in ("ca_cert", "server_name")
        if Connector.is_missing(settings.get(name))
    ]


def server_save_problems(settings: Mapping[str, object]) -> list[Problem]:
    """A ``ca_cert`` that holds no certificate, for ``Connector.save_problems`` (#138).

    NetworkManager refuses such a file only once the profile is stored, and
    doesn't say which setting is wrong. While the server isn't checked, it
    never gets the file, so any works.
    """
    path = settings.get("ca_cert")
    if settings.get("check_server") is False or Connector.is_missing(path) or not Checker.is_file(path):
        return []
    try:
        load_issuers(path)  # type: ignore[arg-type]
    except IssuerUnreadable:
        return [Problem("ca_cert", N_("not a certificate: use PEM or DER"))]
    return []
