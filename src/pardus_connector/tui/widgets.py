"""The small parts that the screens are made of.

A text never goes to Textual as a ``str``, which could be read as markup: a
network's name comes from whoever is nearby. ``plain`` makes one that is only
shown.
"""

from collections.abc import Callable, Sequence
from typing import Any

from rich.text import Text
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.events import Mount
from textual.widget import Widget
from textual.widgets import Button as _Button
from textual.widgets import Input, Select, Static

from pardus_connector.frontends.utils import Fixer


def plain(text: str, style: str = "") -> Text:
    """A text as it is, line by line, with control characters as escapes."""
    return Text("\n".join(Fixer.to_printable(line) for line in text.split("\n")), style=style)


def line(text: str, style: str = "") -> Text:
    """A text on one line, which is cut off where the room ends."""
    shown = Text(Fixer.to_printable(text), style=style, no_wrap=True, overflow="ellipsis")
    return shown


class Label(Static):
    """A text. ``text`` is what it says."""

    def __init__(self, text: str = "", **options: Any) -> None:
        self.text = text
        super().__init__(plain(text), markup=False, **options)

    def show(self, text: str) -> None:
        self.text = text
        self.update(plain(text))


class Button(_Button):
    """A button that can be told apart without colours."""

    BINDINGS = [("space", "press")]

    def __init__(self, text: str, pressed: Callable[[], None], **options: Any) -> None:
        self.text = text
        self._pressed = pressed
        super().__init__(plain(f"[ {text} ]"), **options)

    def show(self, text: str) -> None:
        self.text = text
        self.label = plain(f"[ {text} ]")

    def on_button_pressed(self, event: _Button.Pressed) -> None:
        event.stop()
        self._pressed()


class TakesKeyboard(Widget):
    """An input that can be given the keyboard before it is on the screen, where Textual would forget about it.

    It has to be the last base class: Textual only takes the styles of the first.
    """

    _waits_for_keyboard = False

    def take_keyboard(self) -> None:
        if self.is_mounted:
            self.focus()
        self._waits_for_keyboard = not self.is_mounted

    def on_mount(self) -> None:
        if self._waits_for_keyboard:
            self.focus()


class Entry(Input, TakesKeyboard):
    """A line to type in. ``changed`` hears what somebody typed, and ``entered`` that they pressed Enter."""

    def __init__(
        self, value: str, changed: Callable[[str], None], entered: Callable[[], None], *, secret: bool = False, default: str = "",
        length: int = 0,
    ) -> None:  # fmt: skip
        self._told = value
        self._changed, self._entered = changed, entered
        super().__init__(value, placeholder=Fixer.to_printable(default), password=secret, max_length=length or None)

    def show(self, text: str) -> None:
        """Put a text in. Nobody is told about that."""
        self._told = self.value = text

    def on_input_changed(self, event: Input.Changed) -> None:
        event.stop()
        if self.value != self._told:
            self._told = self.value
            self._changed(self.value)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        event.stop()
        self._entered()


class Choice(Select[int], TakesKeyboard):
    """One of several values, shown with their texts. ``changed`` hears which one somebody chose."""

    def __init__(self, options: Sequence[tuple[object, str]], value: object, changed: Callable[[object], None]) -> None:
        self._changed = changed
        self._told = self._take(options or [(None, "")], value)
        super().__init__(self._lines(), allow_blank=False, value=self._told)

    def _take(self, options: Sequence[tuple[object, str]], value: object) -> int:
        self.values = [each for each, _ in options]
        self.texts = [Fixer.to_printable(text) for _, text in options]
        return self.values.index(value) if value in self.values else 0

    def _lines(self) -> list[tuple[Text, int]]:
        return [(line(text), number) for number, text in enumerate(self.texts)]

    def offer(self, options: Sequence[tuple[object, str]], value: object) -> None:
        """Have these to choose from, with ``value`` chosen. Nobody is told about that."""
        self._told = self._take(options, value)
        if not self._is_whole:
            return
        self.set_options(self._lines())
        self.value = self._told
        self.mutate_reactive(Choice.value)  # the same number can have another text now

    @property
    def _is_whole(self) -> bool:
        """Whether the parts that Textual shows it with are there. When a list is removed they go first, even while it is
        still being drawn, and Textual then ends the program because it can't find them (#140).
        """
        return bool(self.query("SelectCurrent #label")) and bool(self.query("SelectOverlay"))

    def _on_mount(self, event: Mount) -> None:
        if not self._is_whole:
            event.prevent_default()  # which would fill in those parts

    @property
    def chosen(self) -> object:
        return self.values[self._told]

    @property
    def text(self) -> str:
        return self.texts[self._told]

    def choose(self, value: object) -> None:
        """Choose a value, as somebody would."""
        self.value = self.values.index(value)

    def on_select_changed(self, event: Select.Changed) -> None:
        event.stop()
        if isinstance(self.value, int) and self.value != self._told:
            self._told = self.value
            self._changed(self.chosen)


class Field(Horizontal):
    """An input between brackets, so that its place can be seen without colours."""

    def __init__(self, content: Widget) -> None:
        super().__init__(Static(Text("["), classes="bracket"), content, Static(Text("]"), classes="bracket"), classes="field")


class Row(Vertical):
    """One line of a form: what it is, the input, what is wrong with it, and what to know about it. ``focus_on`` gets the keyboard."""

    def __init__(self, name: str, content: Widget, help: str = "", focus_on: TakesKeyboard | None = None) -> None:
        super().__init__()
        self.title, self.content, self.focus_on = name, content, focus_on
        self.problem, self.help = Label(classes="problem"), Label(help, classes="help")

    def compose(self) -> ComposeResult:
        with Horizontal(classes="line"):
            yield Label(self.title, classes="name")
            with Vertical(classes="content"):
                yield self.content
        yield self.problem
        yield self.help

    def on_mount(self) -> None:
        self.note(self.help.text)

    def note(self, text: str) -> None:
        """Say something else about it than before."""
        self.help.show(text)
        self.help.display = bool(text)

    def mark(self, text: str) -> None:
        """Say what is wrong with it. An empty text takes that away."""
        self.problem.show(text)
        self.problem.display = bool(text)
        self.set_class(bool(text), "-wrong")


class Notice(Horizontal):
    """What happened. It stays until it is closed or there is another one. A long one scrolls."""

    def __init__(self) -> None:
        super().__init__()
        self.label = Label()
        self.scroll = VerticalScroll(self.label, can_focus=False)
        self.close_button = Button("x", lambda: self.show(""))

    def compose(self) -> ComposeResult:
        yield self.scroll
        yield self.close_button

    def show(self, text: str, problem: bool = False) -> None:
        """Say this. An empty text takes away what it says."""
        self.label.show(text)
        self.set_class(problem, "-problem")
        self.display = bool(text)

    def on_resize(self) -> None:
        self.scroll.can_focus = self.scroll.max_scroll_y > 0  # so that the arrow keys can move it


class Key(Static):
    """One of the keys at the bottom, which can be clicked too."""

    def __init__(self, key: str, text: str, action: str) -> None:
        self.key, self.text, self._action = key, text, action
        shown = Text(key, style="bold")
        shown.append(f" {text}", style="not bold")
        super().__init__(shown, classes="key", markup=False)

    async def on_click(self) -> None:
        await self.screen.run_action(self._action)


class Bar(Horizontal):
    """The keys that can be used now."""

    def __init__(self, **options: Any) -> None:
        super().__init__(**options)
        self.keys: list[tuple[str, str, str]] = []

    def show(self, keys: Sequence[tuple[str, str, str]]) -> None:
        """Show these: each key, what it does, and the action that a click runs."""
        if list(keys) == self.keys:
            return
        self.keys = list(keys)
        self.remove_children()
        self.mount_all(Key(*each) for each in keys)
