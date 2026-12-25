"""What a form's fields are filled in with: one widget for each kind of question.

Each input gives what
somebody filled in to ``changed``: text as it was typed, a file's path, yes or
no, or ``None`` for nothing.
"""

from collections.abc import Callable, Sequence
from pathlib import Path

from gi.repository import Gtk, Pango

from pardus_connector.frontends.inputs import Question
from pardus_connector.frontends.texts import Texts
from pardus_connector.frontends.utils import Kind
from pardus_connector.frontends.utils import Fixer
from pardus_connector.gui import utils, widgets
from pardus_connector.i18n import N_

Changed = Callable[[object], None]
# Asks for a file: the question, and what to call with the path of the one that was chosen.
ChooseFile = Callable[[str, Callable[[str], None]], None]


class Row(Gtk.Box):
    """One line of a form: what it is, the input, what to know about it, and what is wrong with it.

    ``focus`` is the widget that the keyboard gets to, if the input is made of
    several. Such an input names itself.
    """

    def __init__(self, name: str, content: Gtk.Widget, help: str = "", focus: Gtk.Widget | None = None) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=3)
        self.name, self.content, self.focus = name, content, focus or content
        self._help = help
        self.append(Gtk.Label(label=name, xalign=0, mnemonic_widget=content if focus is None else None))
        self.append(content)
        self.problem = widgets.label("", "pc-problem")
        self.problem.set_visible(False)
        self.append(self.problem)
        self._note = widgets.label(help, "pc-help")
        self._note.set_visible(bool(help))
        self.append(self._note)
        if focus is None:
            widgets.name_it(content, name)
        if isinstance(content, Choice):
            content.connect("notify::selected-item", lambda *_: self._describe())
        self._describe()

    def note(self, help: str) -> None:
        """Say something else about it than before."""
        self._help = help
        self._note.set_label(help)
        self._note.set_visible(bool(help))
        self._describe()

    def mark(self, text: str) -> None:
        """Say what is wrong with it. An empty text takes that away."""
        self.problem.set_label(text)
        self.problem.set_visible(bool(text))
        (self.focus.add_css_class if text else self.focus.remove_css_class)("error")
        if text:
            self.focus.update_state([Gtk.AccessibleState.INVALID], [int(Gtk.AccessibleInvalidState.TRUE)])  # only taken as a number
        else:
            self.focus.reset_state(Gtk.AccessibleState.INVALID)
        self._describe()

    @property
    def about(self) -> str:
        """What a screen reader says about it after its name."""
        # GTK tells it either what a drop-down is called or what is chosen in it. So this has the latter.
        chosen = f"{self.content.text}." if isinstance(self.content, Choice) else ""
        return " ".join(part for part in (chosen, self.problem.get_label(), self._help) if part)

    def _describe(self) -> None:
        self.focus.update_property([Gtk.AccessibleProperty.DESCRIPTION], [self.about])


class Choice(Gtk.DropDown):
    """One of several values, shown with their texts."""

    def __init__(self, options: Sequence[tuple[object, str]], value: object, changed: Changed) -> None:
        super().__init__()
        self._filling = False
        self.offer(options, value)
        self.connect("notify::selected", lambda *_: None if self._filling else changed(self.value))

    def offer(self, options: Sequence[tuple[object, str]], value: object) -> None:
        """Have these to choose from, with ``value`` chosen. Nobody is told about that.

        GTK always has one chosen. So where nothing is chosen yet, the first option has to say that.
        """
        self._filling = True
        self.values = [each for each, _ in options]
        self.texts = [Fixer.to_printable(text) for _, text in options]
        self.set_model(Gtk.StringList.new(self.texts))
        self.set_selected(self.values.index(value) if value in self.values else 0)
        self._filling = False

    @property
    def text(self) -> str:
        number = self.get_selected()
        return self.texts[number] if number < len(self.texts) else ""

    @property
    def value(self) -> object:
        number = self.get_selected()
        return self.values[number] if number < len(self.values) else None

    def choose(self, value: object) -> None:
        """Choose a value, as somebody would."""
        self.set_selected(self.values.index(value))


class FileInput(Gtk.Box):
    """A file, chosen in GTK's dialog. It is opened as the user, when the profile is saved (Q42)."""

    def __init__(self, texts: Texts, name: str, value: object, changed: Changed, choose_file: ChooseFile) -> None:
        super().__init__(spacing=utils.SMALL)
        self._texts, self._name = texts, name
        self._changed = changed
        self._shown = widgets.label("", wrap=False)
        self._shown.set_ellipsize(Pango.EllipsizeMode.END)
        self.button = Gtk.Button(child=widgets.box(widgets.icon(utils.FILE_ICON), self._shown), hexpand=True)
        self.button.connect("clicked", lambda _button: choose_file(name, self.take))
        clear = texts.text(N_("Remove the file: {setting}"), setting=name)
        self.clear = widgets.icon_button(utils.CLEAR_ICON, clear, lambda: self.take(None))
        self.append(self.button)
        self.append(self.clear)
        self._show(value)

    def take(self, value: str | None) -> None:
        """Take the file that was chosen, or none."""
        self._show(value)
        self._changed(value)

    def _show(self, value: object) -> None:
        text = self._texts.text(N_("Choose a file…"))
        if value is not None:
            text = self._texts.file(value)
            if text == value and Path(value).is_file():
                text = Path(value).name  # the rest of the path is in the tooltip
        self._shown.set_label(Fixer.to_printable(text))
        self.button.set_tooltip_text(Fixer.to_printable(value) if isinstance(value, str) else None)
        self.clear.set_sensitive(value is not None)
        widgets.name_it(self.button, f"{self._name}: {Fixer.to_printable(text)}")


def setting(texts: Texts, question: Question, changed: Changed, choose_file: ChooseFile) -> Row:
    """The line for one of a connector's settings."""
    name, help, value = question.name, question.help, question.value
    if question.kind is Kind.NOTHING:
        note = texts.text(N_("Locked by an administrator"))
        text = widgets.label(str(value), selectable=True)  # a text, as nobody gets to a widget that is turned off
        widgets.name_it(text, f"{name}: {value}, {note}")
        content = widgets.box(text, widgets.box(widgets.icon(utils.LOCK_ICON), widgets.label(note, "pc-help")), vertical=True, spacing=3)
        return Row(name, content, help, focus=text)
    if question.kind is Kind.SECRET:
        entry = Gtk.PasswordEntry(show_peek_icon=True, text=value or "", activates_default=True)
        entry.connect("changed", lambda _entry: changed(entry.get_text() or None))
        return Row(name, entry, help)
    if question.kind is Kind.SWITCH:
        switch = Gtk.Switch(active=bool(value), halign=Gtk.Align.START)
        switch.connect("notify::active", lambda *_: changed(switch.get_active()))
        return Row(name, switch, help)
    if question.kind is Kind.CHOICE:
        return Row(name, Choice(question.options, value, changed), help)
    if question.kind is Kind.FILE:
        chooser = FileInput(texts, name, value, changed, choose_file)
        return Row(name, chooser, help, focus=chooser.button)
    text = Gtk.Entry(text="" if value is None else str(value), placeholder_text=question.default or None, activates_default=True)
    text.connect("changed", lambda _entry: changed(text.get_text() or None))
    return Row(name, text, help)
