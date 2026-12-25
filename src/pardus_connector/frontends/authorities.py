"""Filling in a profile's CA from what Active Directory lists (#124), and what people read about it.

What was given comes first, then an administrator's defaults (#128), and only
what is still missing is taken from here. Nothing is chosen where there is a
choice: the person is told what there is.
"""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

from pardus_connector.client import ConnectorInfo, Directory
from pardus_connector.connectors import Connector
from pardus_connector.enrollment.authorities import Authority, CaCertificate, Template
from pardus_connector.enrollment.utils import Obstacle
from pardus_connector.frontends.texts import Texts
from pardus_connector.frontends.utils import Fixer
from pardus_connector.i18n import N_

_OBSTACLES = {
    Obstacle.NOT_FOR_COMPUTERS: N_("it isn't for computers"),
    Obstacle.NO_CLIENT_AUTHENTICATION: N_("it doesn't allow client authentication"),
    Obstacle.NO_DNS_NAME: N_("the certificate doesn't get this PC's DNS name from Active Directory"),
    Obstacle.NEEDS_SIGNATURE: N_("a request needs somebody else's signature"),
    Obstacle.UNKNOWN: N_("Active Directory has no such template"),
}


@dataclass(frozen=True)
class Choice:
    """What Active Directory gives for the settings that are missing."""

    settings: Mapping[str, object] = field(default_factory=dict)  # the issuer's certificate as its content
    authority: Authority | None = None  # the only one that comes into question
    # What the person has to choose, and between what: a setting's name with its possible values.
    open: str = ""
    options: tuple[str, ...] = ()


def missing(connector: ConnectorInfo, settings: Mapping[str, object]) -> list[str]:
    """The settings to look up: those that Active Directory may know and that have no value."""
    return [name for name in connector.from_directory if Connector.is_missing(settings.get(name))]


def choose(connector: ConnectorInfo, settings: Mapping[str, object], directory: Directory) -> Choice:
    """Fill in what is missing in ``settings``, as far as there is only one possibility."""
    wanted = missing(connector, settings)
    found: dict[str, object] = {"controller": directory.controller}

    def choice(authority: Authority | None = None, open: str = "", options: Iterable[str] = ()) -> Choice:
        return Choice({name: found[name] for name in wanted if name in found}, authority, open, tuple(options))

    fitting = [each for each in directory.authorities if _is_as_given(each, settings)]
    if "template" in wanted:
        fitting = [each for each in fitting if each.fitting]
    else:  # a CA that doesn't list the template that was given is better than none
        name = str(settings["template"]).lower()
        fitting = [each for each in fitting if name in {template.name.lower() for template in each.templates}] or fitting
    if len(fitting) > 1:
        names = [each.name for each in fitting]
        if "ca_name" in wanted and len(set(names)) == len(names):
            return choice(open="ca_name", options=names)
        return choice(open="ca_host", options=[each.host for each in fitting])
    if not fitting:
        return choice()
    authority = fitting[0]
    found |= {"ca_host": authority.host, "ca_name": authority.name}
    if authority.certificates:
        found["issuer"] = "".join(certificate.pem for certificate in authority.certificates).encode()
    if len(authority.fitting) == 1:
        found["template"] = authority.fitting[0].name
    elif "template" in wanted:
        return choice(authority, "template", [template.name for template in authority.fitting])
    return choice(authority)


def _is_as_given(authority: Authority, settings: Mapping[str, object]) -> bool:
    """Whether it is the CA that the settings name, as far as they do. A CA's name isn't case-sensitive (MS-WCCE 3.1.1.4.2)."""
    host, name = settings.get("ca_host"), settings.get("ca_name")
    return (Connector.is_missing(host) or str(host).lower() == authority.host.lower()) and (
        Connector.is_missing(name) or str(name).lower() in (authority.name.lower(), authority.label.lower())
    )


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
