"""A display of its own for the window's tests (#118), so that nothing appears on anybody's screen."""

import gc
import os
import shutil
import subprocess
import time

import pytest


@pytest.fixture(scope="session")
def display():
    """An empty virtual screen, set up before GTK is loaded."""
    if shutil.which("Xvfb") is None:
        pytest.skip("needs Xvfb, from the package xvfb")
    read, write = os.pipe()
    command = ["Xvfb", "-displayfd", str(write), "-screen", "0", "1280x1024x24", "-nolisten", "tcp"]
    with pytest.MonkeyPatch.context() as patch, subprocess.Popen(command, pass_fds=[write], stderr=subprocess.DEVNULL) as server:
        try:
            os.close(write)
            with os.fdopen(read) as answer:
                number = answer.readline().strip()  # once it can be used
            assert number, "Xvfb didn't start"
            for name, value in {"DISPLAY": f":{number}", "GDK_BACKEND": "x11", "GTK_A11Y": "test", "GSETTINGS_BACKEND": "memory"}.items():
                patch.setenv(name, value)
            patch.delenv("WAYLAND_DISPLAY", raising=False)
            _load_gtk()
            yield
            _close()
        finally:
            server.terminate()  # or leaving it would wait for ever


def _load_gtk():
    """Load GTK 4, which opens the display."""
    gi = pytest.importorskip("gi")
    try:
        for name in ("Gdk", "Gtk"):
            gi.require_version(name, "4.0")
    except ValueError as error:
        pytest.skip(str(error))
    from gi.repository import Gdk, Gtk  # noqa: F401

    assert Gdk.Display.get_default() is not None


def _close():
    """Leave the display while it is there. GDK ends the whole process if anything needs it later, as a window that Python forgets late would."""
    from gi.repository import Gdk, GLib

    gc.collect()
    while GLib.MainContext.default().iteration(False):
        pass
    Gdk.Display.get_default().close()


def wait_for(condition, seconds=10):
    """Run GTK's loop until something is so."""
    from gi.repository import GLib

    context, end = GLib.MainContext.default(), time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < end, "timed out"
        if not context.iteration(False):
            time.sleep(0.002)


def inside(widget, kind):
    """Every widget of a kind inside another one, in order."""
    found, child = [], widget.get_first_child()
    while child is not None:
        if isinstance(child, kind):
            found.append(child)
        found += inside(child, kind)
        child = child.get_next_sibling()
    return found
