"""Root utilities: the base ``Fixer`` and ``Checker`` that every package's ``utils.py`` builds on.

See CONTRIBUTING.md for the convention.
"""


class Fixer:
    """Turns a value into the expected form. Static methods only.

    Every method returns the fixed value or raises ``ValueError``; it never
    returns a value it couldn't fix.
    Empty for now; methods are added when a feature needs them.
    """


class Checker:
    """Answers yes/no questions about a value. Static methods only.

    Every method returns a ``bool`` and never raises: wrong input returns ``False``.
    Empty for now; methods are added when a feature needs them.
    """
