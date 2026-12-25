"""Filling in a profile's CA from what Active Directory lists (#124, #125).

What was given comes first, then an administrator's defaults (#128), and only
what is still missing is taken from here. Nothing is chosen where there is a
choice: whoever asks is told what there is.
"""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

from pardus_connector.connectors import Connector
from pardus_connector.enrollment.authorities import Authority, Directory


@dataclass(frozen=True)
class Choice:
    """What Active Directory gives for the settings that are missing."""

    settings: Mapping[str, object] = field(default_factory=dict)  # the issuer's certificate as its content
    authority: Authority | None = None  # the only one that comes into question
    # What the person has to choose, and between what: a setting's name with its possible values.
    open: str = ""
    options: tuple[str, ...] = ()


def missing(names: Iterable[str], settings: Mapping[str, object]) -> list[str]:
    """Those of the settings ``names`` that have no value."""
    return [name for name in names if Connector.is_missing(settings.get(name))]


def choose(names: Iterable[str], settings: Mapping[str, object], directory: Directory, for_users: bool = False) -> Choice:
    """Fill in which of ``names`` are missing in ``settings``, as far as there is only one possibility.

    With ``for_users``, the template is one for people's certificates.
    """
    wanted = missing(names, settings)
    found: dict[str, object] = {"controller": directory.controller}

    def choice(authority: Authority | None = None, open: str = "", options: Iterable[str] = ()) -> Choice:
        return Choice({name: found[name] for name in wanted if name in found}, authority, open, tuple(options))

    def templates(authority: Authority) -> list[str]:
        return [template.name for template in (authority.fitting_users if for_users else authority.fitting)]

    fitting = [each for each in directory.authorities if _is_as_given(each, settings)]
    if "template" in wanted:
        fitting = [each for each in fitting if templates(each)]
    else:  # a CA that doesn't list the template that was given is better than none
        name = str(settings["template"]).lower()
        fitting = [each for each in fitting if name in {template.name.lower() for template in each.templates}] or fitting
    if len(fitting) > 1:
        titles = [each.name for each in fitting]
        if "ca_name" in wanted and len(set(titles)) == len(titles):
            return choice(open="ca_name", options=titles)
        return choice(open="ca_host", options=[each.host for each in fitting])
    if not fitting:
        return choice()
    authority = fitting[0]
    found |= {"ca_host": authority.host, "ca_name": authority.name}
    if authority.certificates:
        found["issuer"] = "".join(certificate.pem for certificate in authority.certificates).encode()
    if len(templates(authority)) == 1:
        (found["template"],) = templates(authority)
    elif "template" in wanted:
        return choice(authority, "template", templates(authority))
    return choice(authority)


def _is_as_given(authority: Authority, settings: Mapping[str, object]) -> bool:
    """Whether it is the CA that the settings name, as far as they do. A CA's name isn't case-sensitive (MS-WCCE 3.1.1.4.2)."""
    host, name = settings.get("ca_host"), settings.get("ca_name")
    return (Connector.is_missing(host) or str(host).lower() == authority.host.lower()) and (
        Connector.is_missing(name) or str(name).lower() in (authority.name.lower(), authority.label.lower())
    )
