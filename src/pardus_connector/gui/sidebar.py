"""The list at the side: the networks, each with its profiles and how they do."""

from collections.abc import Callable, Sequence

from gi.repository import Gtk, Pango

from pardus_connector.backends import Target
from pardus_connector.client import ProfileInfo
from pardus_connector.frontends.texts import Texts
from pardus_connector.frontends.utils import Fixer
from pardus_connector.gui import utils, widgets
from pardus_connector.i18n import N_


class Row(Gtk.ListBoxRow):
    """One profile: its name, whom it is for and its status."""

    def __init__(self, texts: Texts, info: ProfileInfo) -> None:
        super().__init__()
        self.info = info
        self._texts = texts
        self._icon = widgets.icon(utils.UNKNOWN_ICON)
        self._name = widgets.label(info.name, wrap=False)
        self._name.set_ellipsize(Pango.EllipsizeMode.END)
        self._status = widgets.label("", "pc-help", wrap=False)
        self._status.set_ellipsize(Pango.EllipsizeMode.END)
        self.set_child(widgets.box(self._icon, widgets.box(self._name, self._status, vertical=True, spacing=0), spacing=utils.SPACE))
        self.update(info)

    def update(self, info: ProfileInfo) -> None:
        self.info = info
        state = self._texts.state(info.status)
        if info.broken:
            state = self._texts.text(N_("{state} (broken file)"), state=state)
        about = f"{self._texts.owner(info)}, {state}"
        self._icon.set_from_icon_name(utils.STATE_ICONS[info.status.state] if info.status is not None else utils.UNKNOWN_ICON)
        self._status.set_label(about)
        widgets.name_it(self, f"{info.name}, {Fixer.to_printable(self._texts.network(info.target))}, {about}")


class Sidebar(Gtk.ScrolledWindow):
    """The list. ``chosen`` is called with a profile's name when somebody chooses it."""

    def __init__(self, texts: Texts, chosen: Callable[[str], None]) -> None:
        super().__init__(hscrollbar_policy=Gtk.PolicyType.NEVER, vexpand=True)
        self._texts = texts
        self._chosen = chosen
        self._filling = False
        self.list = Gtk.ListBox(selection_mode=Gtk.SelectionMode.BROWSE)
        self.list.add_css_class("pc-list")
        self.list.set_header_func(self._head)
        self.list.connect("row-selected", self._selected)
        widgets.name_it(self.list, texts.text(N_("Networks and profiles")))
        self.set_size_request(utils.LIST_WIDTH, -1)
        self.set_child(self.list)

    @property
    def rows(self) -> list[Row]:
        found, row = [], self.list.get_first_child()
        while row is not None:
            if isinstance(row, Row):
                found.append(row)
            row = row.get_next_sibling()
        return found

    def fill(self, infos: Sequence[ProfileInfo], name: str | None) -> None:
        """Show these profiles, with the one called ``name`` chosen. Nobody is told about that choice."""
        ordered = sorted(infos, key=lambda info: (*_order(info.target), info.name))
        self._filling = True
        try:
            if [(info.name, info.target) for info in ordered] == [(row.info.name, row.info.target) for row in self.rows]:
                for row, info in zip(self.rows, ordered, strict=True):  # so the focus and the place in the list stay
                    row.update(info)
            else:
                for row in self.rows:
                    self.list.remove(row)
                for info in ordered:
                    self.list.append(Row(self._texts, info))
            self.list.select_row(next((row for row in self.rows if row.info.name == name), None))
        finally:
            self._filling = False

    def focus(self) -> bool:
        """Let the keyboard get to the chosen profile. Return whether there is one."""
        row = self.list.get_selected_row()
        return row is not None and row.grab_focus()

    def _selected(self, _list: Gtk.ListBox, row: Row | None) -> None:
        if row is not None and not self._filling:
            self._chosen(row.info.name)

    def _head(self, row: Row, before: Row | None) -> None:
        """The network's name above its first profile."""
        if before is not None and before.info.target == row.info.target:
            row.set_header(None)
            return
        target = row.info.target
        text = Fixer.to_printable(self._texts.network(target)) if target is not None else self._texts.text(N_("Unknown network"))
        name = widgets.label(text, "pc-heading", wrap=False)
        name.set_ellipsize(Pango.EllipsizeMode.END)
        shown = widgets.box(widgets.icon(utils.NETWORK_ICONS[target.kind] if target is not None else utils.UNKNOWN_ICON), name)
        shown.add_css_class("pc-network")
        row.set_header(shown)


def _order(target: Target | None) -> tuple[int, str]:
    """The cable networks first, then the Wi-Fi networks, and at the end the profiles whose file can't be read."""
    if target is None:
        return 2, ""
    return list(utils.NETWORK_ICONS).index(target.kind), target.name
