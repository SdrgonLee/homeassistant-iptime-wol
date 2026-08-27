import sys
import unittest
from pathlib import Path
from unittest.mock import Mock


sys.path.insert(0, str(Path(__file__).parents[1] / "iptime_wol_bridge"))

from app.main import BridgeService, IptimeClient, LoginFormParser, Settings  # noqa: E402


def settings(**overrides):
    raw = {
        "router_url": "https://router.example.test",
        "username": "admin",
        "password": "secret",
        "api_token": "x" * 32,
        "verify_ssl": True,
        "request_timeout": 15,
        "session_ttl_seconds": 540,
        "cooldown_seconds": 0,
        "targets": [{"alias": "office_pc", "mac": "AA:BB:CC:DD:EE:FF"}],
    }
    raw.update(overrides)
    return Settings.from_mapping(raw)


class FakeClient:
    def __init__(self):
        self.woken = []

    def wake(self, mac):
        self.woken.append(mac)


def response(url, body="", status=200):
    value = Mock()
    value.url = url
    value.text = body
    value.status_code = status
    value.raise_for_status.side_effect = None
    return value


class FakeSession:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []
        self.headers = {}

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        return self.responses.pop(0)


class SettingsTests(unittest.TestCase):
    def test_normalizes_mac(self):
        value = settings(targets=[{"alias": "office_pc", "mac": "aa-bb-cc-dd-ee-ff"}])
        self.assertEqual(value.targets["office_pc"], "AA:BB:CC:DD:EE:FF")

    def test_rejects_short_api_token(self):
        with self.assertRaisesRegex(ValueError, "at least 24"):
            settings(api_token="short")

    def test_rejects_router_url_credentials(self):
        with self.assertRaisesRegex(ValueError, "must not contain credentials"):
            settings(router_url="https://admin:secret@router.example.test")


class LoginFormParserTests(unittest.TestCase):
    def test_extracts_first_form_without_page_storage(self):
        parser = LoginFormParser()
        parser.feed(
            '<form action="login_handler.cgi" method="post">'
            '<input name="init_status" value="1">'
            '<input type="password" name="passwd">'
            '</form>'
        )
        self.assertEqual(parser.action, "login_handler.cgi")
        self.assertEqual(parser.fields, {"init_status": "1", "passwd": ""})


class BridgeServiceTests(unittest.TestCase):
    def test_authorization_and_allow_list(self):
        client = FakeClient()
        service = BridgeService(settings(), client=client)
        self.assertTrue(service.authorized("Bearer " + "x" * 32))
        self.assertFalse(service.authorized("Bearer wrong"))
        service.wake("office_pc")
        self.assertEqual(client.woken, ["AA:BB:CC:DD:EE:FF"])
        with self.assertRaises(KeyError):
            service.wake("unknown")


class IptimeClientTests(unittest.TestCase):
    login_form = (
        '<form action="login_handler.cgi" method="post">'
        '<input name="init_status" value="1">'
        '<input name="captcha_on" value="0">'
        '<input name="username">'
        '<input name="passwd">'
        '</form>'
    )

    def test_login_preserves_hidden_fields_and_adds_credentials(self):
        fake = FakeSession(
            [
                response("https://router.example.test/", "bootstrap"),
                response("https://router.example.test/sess-bin/login_session.cgi", self.login_form),
                response("https://router.example.test/sess-bin/login.cgi?", "logged in"),
            ]
        )
        client = IptimeClient(settings(), session=fake)
        client.login()
        method, url, kwargs = fake.calls[2]
        self.assertEqual((method, url), ("POST", "https://router.example.test/sess-bin/login_handler.cgi"))
        self.assertEqual(kwargs["data"]["init_status"], "1")
        self.assertEqual(kwargs["data"]["username"], "admin")
        self.assertEqual(kwargs["data"]["passwd"], "secret")

    def test_wake_logs_in_then_posts_expected_form(self):
        fake = FakeSession(
            [
                response("https://router.example.test/", "bootstrap"),
                response("https://router.example.test/sess-bin/login_session.cgi", self.login_form),
                response("https://router.example.test/sess-bin/login.cgi?", "logged in"),
                response("https://router.example.test/sess-bin/timepro.cgi", "expertconfwollist"),
            ]
        )
        client = IptimeClient(settings(), session=fake)
        client.wake("AA:BB:CC:DD:EE:FF")
        method, _, kwargs = fake.calls[3]
        self.assertEqual(method, "POST")
        self.assertIn(("act", "wake"), kwargs["data"])
        self.assertIn(("wakeupchk", "AA:BB:CC:DD:EE:FF"), kwargs["data"])

    def test_expired_local_ttl_logs_in_before_wol(self):
        fake = FakeSession(
            [
                response("https://router.example.test/", "bootstrap"),
                response("https://router.example.test/sess-bin/login_session.cgi", self.login_form),
                response("https://router.example.test/sess-bin/login.cgi?", "logged in"),
                response("https://router.example.test/sess-bin/timepro.cgi", "expertconfwollist"),
            ]
        )
        client = IptimeClient(settings(), session=fake)
        client._authenticated = True
        client._authenticated_at = 0.0
        client.wake("AA:BB:CC:DD:EE:FF")
        self.assertTrue(fake.calls[0][1].endswith("/"))
        self.assertTrue(fake.calls[1][1].endswith("/sess-bin/login_session.cgi"))


if __name__ == "__main__":
    unittest.main()
