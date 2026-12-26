"""What a front end tells people about certificates that pardus-connector requests itself and about what an
administrator set for profiles, and what it warns about."""

import grp
import pwd
from collections.abc import Iterable, Mapping

from pardus_connector.client import CertificateInfo, ConnectorInfo, Defaults
from pardus_connector.connectors import Problem
from pardus_connector.frontends import utils
from pardus_connector.frontends.texts import Texts
from pardus_connector.frontends.utils import Checker, Fixer
from pardus_connector.i18n import N_


def certificate(texts: Texts, info: CertificateInfo) -> tuple[str, list[str]]:
    """Whose certificate it is, and what there is to know about it, line by line."""
    _, time, profiles = texts.text, Fixer.to_local_time, ", ".join(info.profiles)
    if info.user:
        title = _(N_("Certificate of {user} from {source}, for {profiles}"), user=info.user, source=info.source, profiles=profiles)  # fmt: skip
    else:
        title = _(N_("Certificate from {source}, for {profiles}"), source=info.source, profiles=profiles)
    lines = []
    if not info.expires:
        lines.append(_(N_("There is no certificate yet.")))
    elif info.expired:
        lines.append(_(N_("Expired: {time}"), time=time(info.expires)))
        if not info.user:
            lines.append(_(N_("If the network lets in only machines with a valid certificate, pardus-connector can't renew it there. Connect this PC to another network that reaches the CA.")))  # fmt: skip
    else:
        lines.append(_(N_("Expires: {time}"), time=time(info.expires)))
        lines.append(_(N_("Renewal: from {time}"), time=time(info.renewal)))
    if info.wanted:
        lines.append(_(N_("pardus-connector requests one while {user} is at the screen and the domain can be reached."), user=info.user))  # fmt: skip
    if info.attempted:
        if info.problem is None:
            result = _(N_("it worked"))
        else:
            result = info.problem.message(texts.language)
            if info.problem.field:
                result = f"{info.problem.field}: {result}"
        lines.append(_(N_("Last attempt: {time}: {result}"), time=time(info.attempted), result=result))
    if info.request_id:
        lines.append(_(N_("Request: waiting for approval at the CA, as number {request}"), request=info.request_id))
    elif info.waiting:
        lines.append(_(N_("Request: waiting for approval at the CA. pardus-connector asks for it again every day.")))
    elif info.requested and info.user:
        lines.append(_(N_("Request: it isn't known what became of it. Look at the CA, then use `pardus-connector certificate clear --user {user}`."), user=info.user))  # fmt: skip
    elif info.requested:
        lines.append(_(N_("Request: it isn't known what became of it. Look at the CA, then use `pardus-connector certificate clear`.")))  # fmt: skip
    if info.refused:
        lines.append(_(N_("Still using the certificate before it: {profiles}"), profiles=", ".join(info.refused)))
    if info.untested:
        lines.append(_(N_("Not logged in with yet, as they weren't in use: {profiles}"), profiles=", ".join(info.untested)))  # fmt: skip
    return title, lines


def certificate_warnings(texts: Texts, infos: Iterable[CertificateInfo]) -> list[str]:
    """A warning for each certificate that should have been renewed, or whose new one a network refused."""
    _, time, found = texts.text, Fixer.to_local_time, []
    for info in infos:
        profiles, refused = ", ".join(info.profiles), ", ".join(info.refused)
        until = time(info.previous_expires) if info.previous_expires else "?"
        if info.user:  # an old one is nothing to warn about while they are away
            if info.overdue:
                found.append(_(N_("Warning: renewing the certificate of {user} for {profiles} is overdue; see `pardus-connector certificate`."), user=info.user, profiles=profiles))  # fmt: skip
            if info.refused:
                found.append(_(N_("Warning: the new certificate of {user} didn't work for {profiles}, so the old one is still used there; it expires on {time}."), user=info.user, profiles=refused, time=until))  # fmt: skip
            continue
        if info.expired:
            found.append(_(N_("Warning: the certificate for {profiles} expired on {time} and wasn't renewed; see `pardus-connector certificate`."), profiles=profiles, time=time(info.expires)))  # fmt: skip
        elif info.overdue:
            found.append(_(N_("Warning: renewing the certificate for {profiles} is overdue; it expires on {time}. See `pardus-connector certificate`."), profiles=profiles, time=time(info.expires)))  # fmt: skip
        if info.refused:
            found.append(_(N_("Warning: the new certificate didn't work for {profiles}, so the old one is still used there; it expires on {time}."), profiles=refused, time=until))  # fmt: skip
    return found


def group_warnings(texts: Texts) -> list[str]:
    """A warning for everybody who can read stored passwords without being an administrator (Q54)."""
    message = N_("Warning: {user} is in the group {group} without being an administrator, and can read every stored network password.")  # fmt: skip
    return [texts.text(message, user=user, group=utils.NETWORK_GROUP) for user in outsiders()]


def outsiders() -> list[str]:
    """The members of ``netdev`` who aren't administrators (Q54)."""
    try:
        group = grp.getgrnam(utils.NETWORK_GROUP)
    except KeyError:
        return []
    members = set(group.gr_mem) | {account.pw_name for account in pwd.getpwall() if account.pw_gid == group.gr_gid}
    return sorted(user for user in members if not Checker.is_administrator(user))


def from_administrator(texts: Texts, connector: ConnectorInfo, defaults: Defaults, taken: Mapping[str, object]) -> list[str]:
    """A line for each setting in ``taken``, which a profile gets from the administrator's defaults (#128)."""
    lines = []
    for field in connector.fields:
        if field.name not in taken:
            continue
        locked = " (" + texts.text(N_("locked")) + ")" if field.name in defaults.locked else ""
        label = connector.text(field.label, texts.language)
        lines.append(f"{label} ({field.name}): {texts.value(taken[field.name])}{locked}")
    return lines


def lock_warning(texts: Texts, name: str, problems: Iterable[Problem]) -> str | None:
    """A warning if a stored profile differs from what an administrator locked, or ``None``.

    ``problems`` are what the daemon found. The profile keeps working (Q104).
    """
    settings = ", ".join(problem.field for problem in problems if problem.locked)
    if not settings:
        return None
    return texts.text(
        N_("Warning: {name} differs from what an administrator locked: {settings}. It keeps working, and gets the locked values the next time it is changed."),
        name=name, settings=settings,
    )  # fmt: skip
