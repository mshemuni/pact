"""Filling in a profile's CA from what Active Directory lists (#124), and what people read about it.

What was given comes first, then an administrator's defaults (#128), and only
what is still missing is taken from here. Nothing is chosen where there is a
choice: the person is told what there is.
"""

from collections.abc import Mapping

from pardus_connector import ca_settings
from pardus_connector.ca_settings import Choice
from pardus_connector.client import ConnectorInfo, Directory
from pardus_connector.enrollment.authorities import Authority, CaCertificate, Template
from pardus_connector.enrollment.utils import Obstacle
from pardus_connector.frontends.texts import Texts
from pardus_connector.frontends.utils import Fixer
from pardus_connector.i18n import N_

_OBSTACLES = {
    Obstacle.NOT_FOR_COMPUTERS: N_("it isn't for computers"),
    Obstacle.NO_CLIENT_AUTHENTICATION: N_("it doesn't allow client authentication"),
    Obstacle.NOT_FOR_USERS: N_("it isn't for users"),
    Obstacle.NO_PRINCIPAL_NAME: N_("the certificate doesn't get the user's principal name (UPN) from Active Directory"),
    Obstacle.NO_DNS_NAME: N_("the certificate doesn't get this PC's DNS name from Active Directory"),
    Obstacle.NEEDS_SIGNATURE: N_("a request needs somebody else's signature"),
    Obstacle.UNKNOWN: N_("Active Directory has no such template"),
}


def missing(connector: ConnectorInfo, settings: Mapping[str, object]) -> list[str]:
    """The settings to look up: those that Active Directory may know and that have no value."""
    return ca_settings.missing(connector.from_directory, settings)


def choose(connector: ConnectorInfo, settings: Mapping[str, object], directory: Directory) -> Choice:
    """Fill in what is missing in ``settings``, as far as there is only one possibility."""
    return ca_settings.choose(connector.from_directory, settings, directory)


# --- texts ------------------------------------------------------------------------------------


def found(texts: Texts, connector: ConnectorInfo, choice: Choice) -> list[str]:
    """A line for each setting that was found, with a line for each certificate of the CA."""
    lines = []
    for each in connector.fields:
        if each.name not in choice.settings:
            continue
        value = choice.settings[each.name]
        values = [str(value)]
        if isinstance(value, bytes) and choice.authority is not None:
            values = [certificate(texts, item) for item in choice.authority.certificates]
        lines += [f"{connector.text(each.label, texts.language)} ({each.name}): {value}" for value in values]
    return lines


def certificate(texts: Texts, item: CaCertificate) -> str:
    """What to compare a CA's certificate by."""
    template = N_("{subject}, valid until {date}, SHA-256 {fingerprint}")
    date = Fixer.to_local_time(item.expires).partition(" ")[0]
    return texts.text(template, subject=item.subject, date=date, fingerprint=item.fingerprint)


def authority(texts: Texts, item: Authority, everything: bool = False) -> tuple[str, list[str]]:
    """A CA's name, and what there is to know about it. With ``everything``, also the templates that don't fit, and why."""
    _ = texts.text
    lines = [_(N_("Host: {host}"), host=item.host)]
    lines += [_(N_("Certificate: {certificate}"), certificate=certificate(texts, each)) for each in item.certificates]
    if not item.certificates:
        lines.append(_(N_("Certificate: Active Directory has none that is valid today")))
    lines += [_(N_("Template: {template}"), template=_template(each)) for each in item.fitting]
    if not item.fitting:
        lines.append(_(N_("Template: none is for logging a computer in to a network")))
    if everything:
        for each in item.templates:
            if each.obstacles:
                reasons = "; ".join(_(_OBSTACLES[obstacle]) for obstacle in each.obstacles)
                lines.append(_(N_("Doesn't fit: {template}: {reasons}"), template=_template(each), reasons=reasons))
    return f"{item.name} ({item.label})" if item.label else item.name, lines


def _template(item: Template) -> str:
    return f"{item.name} ({item.label})" if item.label and item.label != item.name else item.name
