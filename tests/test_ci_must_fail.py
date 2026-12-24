"""Throwaway: checks that CI shows a failing test as failing (#71). Never merge."""


def test_ci_shows_a_failing_test():
    assert 1 == 2
