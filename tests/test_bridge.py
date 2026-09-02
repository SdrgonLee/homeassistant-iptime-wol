import sys
import time
import unittest
from pathlib import Path
from unittest.mock import Mock

import requests


sys.path.insert(0, str(Path(__file__).parents[1] / "iptime_wol_bridge"))

from app.main import (  # noqa: E402
    AuthenticationError,
    BridgeError,
    BridgeService,
    IptimeClient,
    LoginFormParser,
    Settings,
    WolFrameParser,
    WolListParser,
)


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
    value.content = body.encode("utf-8")
    value.headers = {"Content-Type": "text/html; charset=utf-8"}
    value.status_code = status
    value.raise_for_status.side_effect = None
    return value


class FakeSession:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []
        self.headers = {}
        self.cookies = requests.cookies.RequestsCookieJar()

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


class WolPageParserTests(unittest.TestCase):
    def test_finds_firmware_wol_iframe(self):
        parser = WolFrameParser()
        parser.feed(
            '<iframe src="timepro.cgi?tmenu=iframe&amp;smenu=expertconfwollist&amp;mode=1">'
            '</iframe>'
        )
        self.assertEqual(
            parser.src,
            "timepro.cgi?tmenu=iframe&smenu=expertconfwollist&mode=1",
        )

    def test_selects_wol_form_after_an_unrelated_form(self):
        parser = WolListParser()
        parser.feed(
            '<form action="other.cgi"><input name="query"></form>'
            '<form action="timepro.cgi">'
            '<input type="hidden" name="SMENU" value="expertconfwollist">'
            '<input type="checkbox" name="WAKEUPCHK" value="aa-bb-cc-dd-ee-ff">'
            '</form>'
        )
        self.assertEqual(parser.action, "timepro.cgi")
        self.assertEqual(parser.hidden_fields, [("SMENU", "expertconfwollist")])
        self.assertEqual(parser.targets, {"AA:BB:CC:DD:EE:FF"})

    def test_accepts_an_unclosed_wol_form(self):
        parser = WolListParser()
        parser.feed(
            '<form action="timepro.cgi">'
            '<input name="wakeupchk" value="AA:BB:CC:DD:EE:FF">'
        )
        parser.close()
        self.assertEqual(parser.action, "timepro.cgi")
        self.assertEqual(parser.targets, {"AA:BB:CC:DD:EE:FF"})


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
    wol_list = (
        '<form action="timepro.cgi" method="post">'
        '<input type="hidden" name="tmenu" value="iframe">'
        '<input type="hidden" name="smenu" value="expertconfwollist">'
        '<input type="hidden" name="nomore" value="0">'
        '<input type="checkbox" name="wakeupchk" value="AA:BB:CC:DD:EE:FF">'
        '</form>'
    )

    def test_login_preserves_hidden_fields_and_adds_credentials(self):
        fake = FakeSession(
            [
                response("https://router.example.test/", "bootstrap"),
                response("https://router.example.test/sess-bin/login_session.cgi", self.login_form),
                response(
                    "https://router.example.test/sess-bin/login.cgi?",
                    "efm_session_id setCookie('session-test')",
                ),
                response(
                    "https://router.example.test/sess-bin/timepro.cgi?tmenu=main_frame&smenu=main_frame",
                    "main frame",
                ),
            ]
        )
        client = IptimeClient(settings(), session=fake)
        client.login()
        method, url, kwargs = fake.calls[2]
        self.assertEqual((method, url), ("POST", "https://router.example.test/sess-bin/login_handler.cgi"))
        self.assertEqual(kwargs["data"]["init_status"], "1")
        self.assertEqual(kwargs["data"]["username"], "admin")
        self.assertEqual(kwargs["data"]["passwd"], "secret")
        self.assertEqual(fake.cookies.get("efm_session_id"), "session-test")

    def test_login_rejects_response_without_a_session_cookie(self):
        fake = FakeSession(
            [
                response("https://router.example.test/", "bootstrap"),
                response(
                    "https://router.example.test/sess-bin/login_session.cgi",
                    self.login_form,
                ),
                response(
                    "https://router.example.test/sess-bin/login.cgi?",
                    "login result without cookie",
                ),
            ]
        )
        client = IptimeClient(settings(), session=fake)
        with self.assertRaisesRegex(AuthenticationError, "session cookie"):
            client.login()

    def test_wake_logs_in_then_posts_expected_form(self):
        discovered_list_path = (
            "timepro.cgi?tmenu=iframe&smenu=expertconfwollist&mode=1"
        )
        fake = FakeSession(
            [
                response("https://router.example.test/", "bootstrap"),
                response("https://router.example.test/sess-bin/login_session.cgi", self.login_form),
                response(
                    "https://router.example.test/sess-bin/login.cgi?",
                    "efm_session_id setCookie('session-test')",
                ),
                response(
                    "https://router.example.test/sess-bin/timepro.cgi?tmenu=main_frame&smenu=main_frame",
                    "main frame",
                ),
                response(
                    "https://router.example.test/sess-bin/timepro.cgi?tmenu=expertconf&smenu=remotepc",
                    f'<iframe src="{discovered_list_path}"></iframe>',
                ),
                response(
                    "https://router.example.test/sess-bin/" + discovered_list_path,
                    self.wol_list,
                ),
                response("https://router.example.test/sess-bin/timepro.cgi", "expertconfwollist"),
            ]
        )
        client = IptimeClient(settings(), session=fake)
        client.wake("AA:BB:CC:DD:EE:FF")
        self.assertTrue(fake.calls[5][1].endswith(discovered_list_path))
        method, _, kwargs = fake.calls[6]
        self.assertEqual(method, "POST")
        self.assertIn(("act", "wake"), kwargs["data"])
        self.assertIn(("wakeupchk", "AA:BB:CC:DD:EE:FF"), kwargs["data"])
        self.assertTrue(kwargs["headers"]["Referer"].endswith(discovered_list_path))

    def test_expired_local_ttl_logs_in_before_wol(self):
        fake = FakeSession(
            [
                response("https://router.example.test/", "bootstrap"),
                response("https://router.example.test/sess-bin/login_session.cgi", self.login_form),
                response(
                    "https://router.example.test/sess-bin/login.cgi?",
                    "efm_session_id setCookie('session-test')",
                ),
                response(
                    "https://router.example.test/sess-bin/timepro.cgi?tmenu=main_frame&smenu=main_frame",
                    "main frame",
                ),
                response("https://router.example.test/sess-bin/timepro.cgi?tmenu=expertconf&smenu=remotepc", "wol page"),
                response(
                    "https://router.example.test/sess-bin/timepro.cgi?tmenu=iframe&smenu=expertconfwollist",
                    self.wol_list,
                ),
                response("https://router.example.test/sess-bin/timepro.cgi", "expertconfwollist"),
            ]
        )
        client = IptimeClient(settings(), session=fake)
        client._authenticated = True
        client._authenticated_at = 0.0
        client.wake("AA:BB:CC:DD:EE:FF")
        self.assertTrue(fake.calls[0][1].endswith("/"))
        self.assertTrue(fake.calls[1][1].endswith("/sess-bin/login_session.cgi"))


    def test_wake_rejects_mac_missing_from_router_list(self):
        fake = FakeSession(
            [
                response(
                    "https://router.example.test/sess-bin/timepro.cgi?tmenu=expertconf&smenu=remotepc",
                    "wol page",
                ),
                response(
                    "https://router.example.test/sess-bin/timepro.cgi?tmenu=iframe&smenu=expertconfwollist",
                    self.wol_list.replace(
                        "AA:BB:CC:DD:EE:FF", "11:22:33:44:55:66"
                    ),
                ),
            ]
        )
        client = IptimeClient(settings(), session=fake)
        client._authenticated = True
        client._authenticated_at = time.monotonic()
        with self.assertRaisesRegex(BridgeError, "not registered"):
            client.wake("AA:BB:CC:DD:EE:FF")


if __name__ == "__main__":
    unittest.main()
