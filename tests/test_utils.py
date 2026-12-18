import pytest

from pact.utils import Checker, Fixer


@pytest.mark.parametrize("cls", [Fixer, Checker])
def test_only_static_methods(cls):
    for name, attr in vars(cls).items():
        if name.startswith("__"):
            continue
        assert isinstance(attr, staticmethod), f"{cls.__name__}.{name} is not a @staticmethod"


@pytest.mark.parametrize(
    ("check", "good", "bad"),
    [
        (Checker.is_text, ["", "abc"], [None, 1, b"abc", ["a"]]),
        (Checker.is_number, [0, -3, 1.5, 10**30], [True, False, "1", None, float("nan"), float("inf")]),
        (Checker.is_boolean, [True, False], [0, 1, "yes", None]),
    ],
)
def test_checkers(check, good, bad):
    assert all(check(v) is True for v in good)
    assert all(check(v) is False for v in bad)


def test_is_file(tmp_path):
    path = tmp_path / "ca.pem"
    path.write_text("x")
    assert Checker.is_file(path) is True
    assert Checker.is_file(str(path)) is True
    assert Checker.is_file(tmp_path) is False  # a directory
    assert Checker.is_file(tmp_path / "missing.pem") is False


@pytest.mark.parametrize("value", [None, 42, b"/etc/passwd", "bad\0path", "", object(), ["a"]])
def test_checkers_never_raise(value):
    for check in (Checker.is_text, Checker.is_number, Checker.is_boolean, Checker.is_file):
        assert check(value) in (True, False)
