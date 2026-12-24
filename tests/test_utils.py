import pytest

from pardus_connector.utils import Checker, Fixer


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
        (
            Checker.is_user_name,
            ["alice", "alice@example.org", "EXAMPLE\\alice", "a.b-c_d", "ö" * 3, "x" * 256],
            ["", ".", "..", "a b", "a:b", "a/b", "a\tb", "a\nb", "a\0b", " alice", "x" * 257, None, 1],
        ),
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
    for check in (Checker.is_text, Checker.is_number, Checker.is_boolean, Checker.is_file, Checker.is_user_name, Checker.is_profile_name, Checker.is_cable_prefix):
        assert check(value) in (True, False)


@pytest.mark.parametrize(
    ("value", "expected"),
    [("yes", True), ("No", False), (" TRUE ", True), ("off", False), ("1", True), ("0", False), (True, True), (False, False)],
)
def test_to_boolean(value, expected):
    assert Fixer.to_boolean(value) is expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [("5", 5), (" -3 ", -3), ("2.5", 2.5), (7, 7), (1.5, 1.5)],
)
def test_to_number(value, expected):
    result = Fixer.to_number(value)
    assert result == expected and type(result) is type(expected)


@pytest.mark.parametrize("fix", [Fixer.to_boolean, Fixer.to_number])
@pytest.mark.parametrize("value", ["", "maybe", "nan", "inf", None, [1], object()])
def test_fixers_raise_value_error_for_what_they_cant_fix(fix, value):
    with pytest.raises(ValueError):
        fix(value)


def test_to_number_refuses_booleans():
    with pytest.raises(ValueError):
        Fixer.to_number(True)


def test_is_profile_name():
    for good in ("office", "eno1-machine", "Corp_WiFi.2", "a", "x" * 64):
        assert Checker.is_profile_name(good) is True, good
    for bad in ("", ".hidden", "-x", "_x", "a/b", "../x", "a b", "ö", "x" * 65, None, 5):
        assert Checker.is_profile_name(bad) is False, bad


def test_is_cable_prefix():
    for good in ("pardus-connector", "CORP", "a.b_c-1", "-", "x" * 32):
        assert Checker.is_cable_prefix(good) is True, good
    for bad in ("", "a b", "a/b", "ö", "x\n", "x" * 33, None, 5):
        assert Checker.is_cable_prefix(bad) is False, bad
