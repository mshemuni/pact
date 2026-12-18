# Contributing to pact

pact's design and the decisions behind it are in [todo.md](todo.md). This file lists the code conventions that every contribution follows, including new connectors.

Names in the examples (`TIMEOUT`, `number`, `is_ip`, `eap_method`, `string`, `name`, …) only illustrate the convention; they aren't real pact APIs.

## Packages and `utils.py`

- Code is organized in **packages**, and a package may have **subpackages**.
- Every package and subpackage has a **`utils.py`**, which holds:
  - static values, as module-level **UPPERCASE** constants (for example `TIMEOUT = 30`);
  - two classes, **`Fixer`** and **`Checker`**, that contain **only `@staticmethod`s**.

The root `Fixer` and `Checker` in `src/pact/utils.py` start empty. Methods are added when a feature needs them.

### `Fixer`

A `Fixer` method takes a value, fixes it and returns it. For example, a `Fixer.number(value)` would turn `" 42 "` into `42`.

If the value can't be fixed, the method raises **`ValueError`**. It never quietly returns a value it couldn't fix.

### `Checker`

A `Checker` method takes a value and returns a `bool`. For example, a `Checker.is_ip(value)` would say whether `value` is an IP address.

It **never raises**. Wrong input, including the wrong type, returns `False`.

### Subpackages

A subpackage's `Fixer` and `Checker` **subclass the parent package's** `Fixer` and `Checker`. They inherit the parent's methods and add their own:

```python
# pact/connectors/utils.py
from pact.utils import Checker as _Checker, Fixer as _Fixer

class Fixer(_Fixer):          # inherits the parent's methods, adds its own
    @staticmethod
    def eap_method(value) -> str: ...

class Checker(_Checker):
    @staticmethod
    def is_eap_method(value) -> bool: ...
```

### Rules

1. **A parent's `utils.py` never imports from its subpackages.** Each subpackage imports its parent's `utils`, so an import in the other direction would be circular.

2. **Static methods have no `cls`.** When a method calls another one by class name, it always gets that class's version, even when it is called through a subclass:

   ```python
   # pact/utils.py
   class Fixer:
       @staticmethod
       def string(value) -> str: ...

       @staticmethod
       def name(value) -> str:
           return Fixer.string(value).lower()   # always pact.utils.Fixer.string

   # pact/connectors/utils.py
   class Fixer(_Fixer):
       @staticmethod
       def string(value) -> str: ...            # not used by Fixer.name()
   ```

   In `pact.connectors.utils`, `Fixer.name(x)` still calls the parent's `string()`. This is an accepted limitation of static-only classes. If a subclass needs a method to use its own override, it overrides that method too.
