"""GTK's own dialogs. A test gives the window others, as nobody answers there."""

from collections.abc import Callable

from gi.repository import Gio, GLib, Gtk


def choose_file(window: Gtk.Window, title: str, chosen: Callable[[str], None]) -> None:
    """Have a file chosen. ``chosen`` gets its path, and isn't called if nobody chooses one."""

    def answered(dialog: Gtk.FileDialog, result: Gio.AsyncResult) -> None:
        try:
            file = dialog.open_finish(result)
        except GLib.Error:  # closed without choosing
            return
        path = file.get_path() if file is not None else None
        if path is not None:
            chosen(path)

    Gtk.FileDialog(title=title, modal=True).open(window, None, answered)


def confirm(window: Gtk.Window, question: str, yes: str, no: str, confirmed: Callable[[], None]) -> None:
    """Ask before something that can't be undone. Escape and Enter both mean ``no``."""

    def answered(dialog: Gtk.AlertDialog, result: Gio.AsyncResult) -> None:
        try:
            answer = dialog.choose_finish(result)
        except GLib.Error:
            return
        if answer == 1:
            confirmed()

    dialog = Gtk.AlertDialog(modal=True, message=question, cancel_button=0, default_button=0)
    dialog.set_buttons([no, yes])
    dialog.choose(window, None, answered)
