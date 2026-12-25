"""The small parts that the pages are made of. Each has what a screen reader needs to say."""

from collections.abc import Callable, Iterable

from gi.repository import GLib, Gtk, Pango

from pardus_connector.frontends.utils import Fixer
from pardus_connector.gui import utils


def label(text: str, *classes: str, wrap: bool = True, selectable: bool = False) -> Gtk.Label:
    """A text at the start of its line. It never takes markup: a network's name could hold some."""
    shown = Gtk.Label(label=text, xalign=0, wrap=wrap, selectable=selectable, natural_wrap_mode=Gtk.NaturalWrapMode.WORD)
    if wrap:
        shown.set_wrap_mode(Pango.WrapMode.WORD_CHAR)
    for name in classes:
        shown.add_css_class(name)
    return shown


def name_it(widget: Gtk.Widget, name: str, description: str = "") -> None:
    """Tell a screen reader what a widget is, and what to know about it."""
    widget.update_property([Gtk.AccessibleProperty.LABEL], [name])
    if description:
        widget.update_property([Gtk.AccessibleProperty.DESCRIPTION], [description])


def icon_button(icon: str, name: str, clicked: Callable[[], None]) -> Gtk.Button:
    """A button with only an icon. Its name is shown when the mouse is over it, and read by a screen reader."""
    button = Gtk.Button(icon_name=icon, tooltip_text=name)
    name_it(button, name)
    button.connect("clicked", lambda _button: clicked())
    return button


def text_button(text: str, clicked: Callable[[], None], *classes: str) -> Gtk.Button:
    button = Gtk.Button(label=text)
    for name in classes:
        button.add_css_class(name)
    button.connect("clicked", lambda _button: clicked())
    return button


def icon(name: str) -> Gtk.Image:
    """An icon beside a text that says the same, so a screen reader leaves it out."""
    return Gtk.Image(icon_name=name, accessible_role=Gtk.AccessibleRole.PRESENTATION)


def box(*widgets: Gtk.Widget, vertical: bool = False, spacing: int = utils.SMALL) -> Gtk.Box:
    made = Gtk.Box(orientation=Gtk.Orientation.VERTICAL if vertical else Gtk.Orientation.HORIZONTAL, spacing=spacing)
    for widget in widgets:
        made.append(widget)
    return made


def clear(container: Gtk.Box) -> None:
    child = container.get_first_child()
    while child is not None:
        container.remove(child)
        child = container.get_first_child()


def facts(rows: Iterable[tuple[str, str]]) -> Gtk.Grid:
    """What there is to know about something, a line each: what it is, and its value."""
    grid = Gtk.Grid(column_spacing=utils.SPACE, row_spacing=utils.SMALL)
    for number, (name, value) in enumerate(rows):
        title = label(name, "dim-label")
        title.set_valign(Gtk.Align.START)
        shown = label(Fixer.to_printable(value), selectable=True)
        shown.set_hexpand(True)
        name_it(shown, f"{name}: {Fixer.to_printable(value)}")
        grid.attach(title, 0, number, 1, 1)
        grid.attach(shown, 1, number, 1, 1)
    return grid


def section(title: str, content: Gtk.Widget) -> Gtk.Box:
    """A part of a page, with a heading and a frame."""
    heading = Gtk.Label(label=title, xalign=0, accessible_role=Gtk.AccessibleRole.HEADING)
    heading.add_css_class("pc-heading")
    content.add_css_class("pc-section")
    made = box(heading, Gtk.Frame(child=content), vertical=True)
    name_it(made, title)
    return made


def page(content: Gtk.Widget) -> Gtk.ScrolledWindow:
    """A page that scrolls."""
    for side in ("top", "bottom", "start", "end"):
        getattr(content, f"set_margin_{side}")(utils.MARGIN)
    return Gtk.ScrolledWindow(child=content, hexpand=True, vexpand=True, hscrollbar_policy=Gtk.PolicyType.NEVER)


def scroll_to(page: Gtk.ScrolledWindow, widget: Gtk.Widget) -> None:
    """Scroll a ``page`` until the whole ``widget`` can be seen, once its new size is known: a frame later."""
    frames = iter((GLib.SOURCE_CONTINUE, GLib.SOURCE_REMOVE))

    def scroll(*_arguments: object) -> bool:
        again = next(frames)
        if again == GLib.SOURCE_REMOVE and widget.is_ancestor(page):
            page.get_child().scroll_to(widget, None)
        return again

    page.add_tick_callback(scroll)


class Notice(Gtk.Box):
    """A line under the header bar about what happened. It stays until it is closed or there is another one."""

    def __init__(self, close: str) -> None:
        super().__init__(spacing=utils.SPACE, visible=False, accessible_role=Gtk.AccessibleRole.ALERT)
        self.add_css_class("pc-notice")
        self._icon = icon(utils.INFORMATION_ICON)
        self.label = label("", selectable=True)
        self.label.set_hexpand(True)
        self.close = icon_button(utils.CLOSE_ICON, close, self.dismiss)
        self.close.set_valign(Gtk.Align.START)
        for widget in (self._icon, self.label, self.close):
            self.append(widget)

    def tell(self, text: str, problem: bool = False) -> None:
        self._icon.set_from_icon_name(utils.WARNING_ICON if problem else utils.INFORMATION_ICON)
        self.label.set_label(text)
        self.set_visible(True)

    def dismiss(self) -> None:
        self.set_visible(False)

    @property
    def text(self) -> str:
        """What it says now. Empty while it is hidden."""
        return self.label.get_label() if self.get_visible() else ""
