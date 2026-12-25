"""The list at the side: the networks, each with its profiles and how they do."""

from collections.abc import Callable, Sequence

from rich.text import Text
from textual.widgets import OptionList
from textual.widgets.option_list import Option

from pardus_connector.client import ProfileInfo
from pardus_connector.frontends import pages
from pardus_connector.frontends.texts import Texts
from pardus_connector.tui import widgets


class Sidebar(OptionList):
    """The list. ``chosen`` is called with a profile's name when somebody chooses it."""

    def __init__(self, texts: Texts, chosen: Callable[[str], None]) -> None:
        super().__init__(id="sidebar")
        self._texts, self._chosen = texts, chosen
        self.rows: list[tuple[str | None, str]] = []  # each with its profile's name. A network has none

    def fill(self, infos: Sequence[ProfileInfo], name: str | None) -> None:
        """Show these profiles, with the one called ``name`` chosen. Nobody is told about that choice."""
        lines: list[tuple[str | None, str]] = []
        before = None
        for info in pages.in_order(infos):
            if before is None or before.target != info.target:
                lines.append((None, pages.heading(self._texts, info)))
            lines.append((info.name, f"{info.name}\n  {pages.summary(self._texts, info)}"))
            before = info
        with self.prevent(OptionList.OptionHighlighted):
            if [key for key, _ in lines] == [key for key, _ in self.rows]:  # so the place in the list stays
                for number, (each, was) in enumerate(zip(lines, self.rows, strict=True)):
                    if each != was:
                        self.replace_option_prompt_at_index(number, self._prompt(each[1]))
            else:
                self.clear_options()
                self.add_options([Option(self._prompt(text), disabled=key is None) for key, text in lines])
            self.rows = lines
            self.can_focus = bool(lines)
            names = [key for key, _ in lines]
            self.highlighted = names.index(name) if name in names else None

    @staticmethod
    def _prompt(text: str) -> Text:
        return Text("\n").join(widgets.line(each) for each in text.split("\n"))

    @property
    def name_there(self) -> str | None:
        """The profile that is chosen in the list."""
        return self.rows[self.highlighted][0] if self.highlighted is not None and self.highlighted < len(self.rows) else None

    def on_option_list_option_highlighted(self, event: OptionList.OptionHighlighted) -> None:
        event.stop()
        if self.name_there is not None:
            self._chosen(self.name_there)
