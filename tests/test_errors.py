import pytest

from pardus_connector.errors import (
    AuthenticationFailed,
    AuthenticationTimeout,
    BackupFailed,
    CommandFailed,
    PardusConnectorError,
)


def all_error_classes(cls=PardusConnectorError):
    yield cls
    for sub in cls.__subclasses__():
        yield from all_error_classes(sub)


def test_codes_are_unique():
    codes = [cls.code for cls in all_error_classes()]
    assert len(codes) == len(set(codes))


@pytest.mark.parametrize(
    ("error", "message"),
    [
        (
            AuthenticationFailed(interface="eno1", reason="server rejected the certificate"),
            "802.1X authentication failed on eno1: server rejected the certificate",
        ),
        (
            AuthenticationTimeout(interface="eno1", seconds=75),
            "802.1X authentication on eno1 got no answer within 75 seconds",
        ),
        (
            CommandFailed(command="nmcli connection up pardus-connector-eno1", status=4, output="Activation failed"),
            "nmcli connection up pardus-connector-eno1 failed with exit status 4: Activation failed",
        ),
        (
            BackupFailed(path="/etc/sssd/sssd.conf", reason="disk full"),
            "could not back up /etc/sssd/sssd.conf, so it was not changed: disk full",
        ),
    ],
)
def test_str_fills_in_the_template(error, message):
    assert str(error) == message


def test_values_are_kept():
    error = AuthenticationTimeout(interface="wlan0", seconds=30)
    assert error.code == "authentication-timeout"
    assert error.values == {"interface": "wlan0", "seconds": 30}


def test_missing_value_shows_a_placeholder():
    # Raising an error must never fail because a value was forgotten.
    assert str(AuthenticationFailed(interface="eno1")) == "802.1X authentication failed on eno1: <reason?>"


@pytest.mark.parametrize("cls", list(all_error_classes()))
def test_every_error_is_one_of_ours(cls):
    with pytest.raises(PardusConnectorError):
        raise cls()
