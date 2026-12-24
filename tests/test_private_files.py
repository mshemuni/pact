"""Whether NetworkManager reads a named user's certificates and keys as that user (CVE-2025-9615, #83).

A fake helper stands in for NetworkManager's: nothing touches the system.
"""

import pytest

from pardus_connector.backends import supplicant
from pardus_connector.backends import utils as backends_utils

# NetworkManager's helper, as each version answers: it reads its command from standard input.
HELPER = """#!/bin/sh
command=$(tr '\\0' '\\n')
printf '%s' "$command" > "$0.asked"
case "$command" in
  {known}) exit 2 ;;
  *) exit 1 ;;
esac
"""


@pytest.fixture
def helper(tmp_path, monkeypatch):
    """Put a fake helper where Debian's is, and none where upstream's is."""
    path = tmp_path / "nm-daemon-helper"
    monkeypatch.setattr(backends_utils, "NM_DAEMON_HELPERS", (path, tmp_path / "libexec" / "nm-daemon-helper"))

    def install(known="read-file-as-user", script=None):
        path.write_text(script or HELPER.format(known=known))
        path.chmod(0o755)
        return path

    return install


def test_a_helper_that_reads_files_as_the_user(helper):
    path = helper()
    assert supplicant.checks_private_files() is True
    assert (path.parent / "nm-daemon-helper.asked").read_text() == "read-file-as-user"  # and nothing to read


def test_a_helper_without_it(helper):
    helper(known="resolve-address")  # as before 1.52.2
    assert supplicant.checks_private_files() is False


def test_without_a_helper_it_cant_be_told(helper, caplog):
    assert supplicant.checks_private_files() is None


def test_an_unexpected_answer_cant_be_told(helper, caplog):
    helper(script="#!/bin/sh\nexit 3\n")
    assert supplicant.checks_private_files() is None
    assert "gave exit status 3" in caplog.text
