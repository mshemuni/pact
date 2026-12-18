import pytest

from pact.utils import Checker, Fixer


@pytest.mark.parametrize("cls", [Fixer, Checker])
def test_only_static_methods(cls):
    for name, attr in vars(cls).items():
        if name.startswith("__"):
            continue
        assert isinstance(attr, staticmethod), f"{cls.__name__}.{name} is not a @staticmethod"
