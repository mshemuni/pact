"""Tests that need neither a network nor pardus-connector's service."""

import pytest
from pardus_connector.connectors import Login, Scope, discover

from campus_connector.account import CampusAccount
from campus_connector.login import CampusLogin

NETWORK = {"realm": "campus.example.edu", "check_server": False}
ACCOUNT = NETWORK | {"number": "20260001", "password": "s3cret"}


def messages(connector, settings, language="en"):
    return {problem.field: problem.message(language) for problem in connector.validate(settings)}


def test_pardus_connector_finds_them():
    found = discover()
    assert found["campus-account"] is CampusAccount and found["campus-login"] is CampusLogin


def test_an_account():
    connector = CampusAccount()
    assert connector.validate(ACCOUNT) == []
    eap = connector.build(ACCOUNT, Scope.USER)
    assert (eap.identity, eap.anonymous_identity) == ("20260001@campus.example.edu", "anonymous@campus.example.edu")
    assert eap.password == "s3cret" and "s3cret" not in repr(eap)


@pytest.mark.parametrize("number", ["2026001", "2026000a", "٢٠٢٦٠٠٠١", "2026 0001"])
def test_a_wrong_student_number(number):
    assert messages(CampusAccount(), ACCOUNT | {"number": number}) == {"number": "must have 8 digits"}


def test_every_mistake_at_once():
    problems = messages(CampusAccount(), {"number": " "})
    assert set(problems) == {"number", "password", "realm", "ca_cert", "server_name"}  # the server is checked by default


@pytest.mark.parametrize("typed", ["ayse", "ayse@example.edu", "EXAMPLE\\ayse"])
def test_a_login_to_the_pc(typed):
    connector = CampusLogin()
    assert connector.validate(NETWORK) == []
    assert connector.build(NETWORK, Scope.USER) is None
    eap = connector.build_from_login(NETWORK, Login("ayse", typed, "s3cret"))
    assert (eap.identity, eap.password) == ("ayse@campus.example.edu", "s3cret")
