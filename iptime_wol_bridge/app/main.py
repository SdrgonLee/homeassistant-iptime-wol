from __future__ import annotations

import hmac
import json
import logging
import os
import re
import threading
import time
from dataclasses import dataclass
from html.parser import HTMLParser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

import requests
from urllib3.exceptions import InsecureRequestWarning


LOG = logging.getLogger("iptime_wol_bridge")
MAC_RE = re.compile(r"^(?:[0-9A-F]{2}:){5}[0-9A-F]{2}$")
ALIAS_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
LOGIN_SESSION_PATH = "/sess-bin/login_session.cgi"
LOGIN_HANDLER_PATH = "/sess-bin/login_handler.cgi"
SESSION_COOKIE_NAME = "efm_session_id"
MAIN_FRAME_PATH = "/sess-bin/timepro.cgi?tmenu=main_frame&smenu=main_frame"
WOL_PATH = "/sess-bin/timepro.cgi"
WOL_PAGE_PATH = "/sess-bin/timepro.cgi?tmenu=expertconf&smenu=remotepc"
WOL_LIST_PATH = "/sess-bin/timepro.cgi?tmenu=iframe&smenu=expertconfwollist"


class BridgeError(RuntimeError):
    """An expected bridge failure safe to return to Home Assistant."""


class AuthenticationError(BridgeError):
    """Router authentication failed."""


class CaptchaRequired(AuthenticationError):
    """The router requires interactive CAPTCHA input."""


class LoginFormParser(HTMLParser):
    """Extract the first form and its named inputs without retaining page HTML."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.in_form = False
        self.complete = False
        self.action: str | None = None
        self.fields: dict[str, str] = {}

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = {key.lower(): value or "" for key, value in attrs}
        tag = tag.lower()
        if tag == "form" and not self.in_form and not self.complete:
            self.in_form = True
            self.action = attributes.get("action", "")
        elif tag == "input" and self.in_form:
            name = attributes.get("name")
            if name:
                self.fields[name] = attributes.get("value", "")

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form" and self.in_form:
            self.in_form = False
            self.complete = True


class WolListParser(HTMLParser):
    """Extract the WOL list form without retaining the router page."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.in_form = False
        self.action: str | None = None
        self.hidden_fields: list[tuple[str, str]] = []
        self.targets: set[str] = set()
        self._candidate_action: str | None = None
        self._candidate_hidden: list[tuple[str, str]] = []
        self._candidate_targets: set[str] = set()
        self.form_count = 0
        self.input_count = 0
        self.wake_field_count = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = {key.lower(): value or "" for key, value in attrs}
        tag = tag.lower()
        if tag == "form" and not self.in_form:
            self.form_count += 1
            self.in_form = True
            self._candidate_action = attributes.get("action", "")
            self._candidate_hidden = []
            self._candidate_targets = set()
        elif tag == "input" and self.in_form:
            self.input_count += 1
            name = attributes.get("name", "")
            value = attributes.get("value", "").strip()
            field_type = attributes.get("type", "text").lower()
            if field_type == "hidden" and name:
                self._candidate_hidden.append((name, value))
            elif name.lower() == "wakeupchk":
                self.wake_field_count += 1
                normalized = value.upper().replace("-", ":")
                if MAC_RE.fullmatch(normalized):
                    self._candidate_targets.add(normalized)

    def _commit_candidate(self) -> None:
        if self._candidate_targets and self.action is None:
            self.action = self._candidate_action
            self.hidden_fields = self._candidate_hidden
            self.targets = self._candidate_targets

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form" and self.in_form:
            self._commit_candidate()
            self.in_form = False

    def close(self) -> None:
        super().close()
        if self.in_form:
            self._commit_candidate()
            self.in_form = False


class WolFrameParser(HTMLParser):
    """Find the firmware-provided WOL iframe URL on the parent page."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.src: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() not in {"iframe", "frame"} or self.src is not None:
            return
        attributes = {key.lower(): value or "" for key, value in attrs}
        src = attributes.get("src", "")
        if "expertconfwollist" in src.lower():
            self.src = src

@dataclass(frozen=True)
class Settings:
    router_url: str
    username: str
    password: str
    api_token: str
    verify_ssl: bool
    request_timeout: int
    session_ttl_seconds: int
    cooldown_seconds: int
    targets: dict[str, str]

    @classmethod
    def from_mapping(cls, raw: dict[str, Any]) -> "Settings":
        router_url = str(raw.get("router_url", "")).strip().rstrip("/")
        parsed = urlparse(router_url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("router_url must be an absolute HTTP or HTTPS URL")
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("router_url must not contain credentials, query, or fragment")

        username = str(raw.get("username") or "")
        password = str(raw.get("password") or "")
        api_token = str(raw.get("api_token") or "")
        if not username or not password:
            raise ValueError("username and password are required")
        if len(api_token) < 24:
            raise ValueError("api_token must contain at least 24 characters")

        targets: dict[str, str] = {}
        for item in raw.get("targets") or []:
            alias = str(item.get("alias", "")).strip().lower()
            mac = str(item.get("mac", "")).strip().upper().replace("-", ":")
            if not ALIAS_RE.fullmatch(alias):
                raise ValueError(f"invalid target alias: {alias!r}")
            if not MAC_RE.fullmatch(mac):
                raise ValueError(f"invalid MAC address for target {alias!r}")
            if alias in targets:
                raise ValueError(f"duplicate target alias: {alias!r}")
            targets[alias] = mac
        if not targets:
            raise ValueError("at least one target is required")

        return cls(
            router_url=router_url,
            username=username,
            password=password,
            api_token=api_token,
            verify_ssl=bool(raw.get("verify_ssl", True)),
            request_timeout=int(raw.get("request_timeout", 15)),
            session_ttl_seconds=int(raw.get("session_ttl_seconds", 540)),
            cooldown_seconds=int(raw.get("cooldown_seconds", 10)),
            targets=targets,
        )


class IptimeClient:
    def __init__(self, settings: Settings, session: requests.Session | None = None):
        self.settings = settings
        if not settings.verify_ssl:
            requests.packages.urllib3.disable_warnings(InsecureRequestWarning)
        self.session = session or requests.Session()
        self.session.headers.update({"User-Agent": "HomeAssistant-ipTIME-WOL-Bridge/0.1"})
        self._authenticated = False
        self._authenticated_at: float | None = None
        self._lock = threading.Lock()

    def _url(self, path: str) -> str:
        return urljoin(f"{self.settings.router_url}/", path.lstrip("/"))

    def _request(self, method: str, path: str, **kwargs: Any) -> requests.Response:
        try:
            return self.session.request(
                method,
                self._url(path),
                timeout=self.settings.request_timeout,
                verify=self.settings.verify_ssl,
                **kwargs,
            )
        except requests.RequestException as exc:
            raise BridgeError(f"router request failed: {exc.__class__.__name__}") from exc

    @staticmethod
    def _looks_like_login(response: requests.Response) -> bool:
        path = urlparse(response.url).path.lower()
        body = response.text.lower()
        return (
            path.endswith("/login_session.cgi")
            or 'action="login_handler.cgi"' in body
            or "action='/sess-bin/login_handler.cgi'" in body
            or ('name="passwd"' in body and 'name="username"' in body)
        )

    def login(self) -> None:
        bootstrap = self._request("GET", "/")
        bootstrap.raise_for_status()
        page = self._request(
            "GET",
            LOGIN_SESSION_PATH,
            headers={"Referer": bootstrap.url},
        )
        page.raise_for_status()
        parser = LoginFormParser()
        parser.feed(page.text)
        if parser.action is None:
            raise AuthenticationError("router login form was not found")

        action = urljoin(page.url, parser.action)
        expected = self._url(LOGIN_HANDLER_PATH)
        if urlparse(action)._replace(query="", fragment="") != urlparse(expected):
            raise AuthenticationError("router returned an unexpected login endpoint")

        payload = dict(parser.fields)

        if payload.get("captcha_on") == "1":
            raise CaptchaRequired("router CAPTCHA is enabled; unattended login is unavailable")

        payload["username"] = self.settings.username
        payload["passwd"] = self.settings.password
        payload["captcha_code"] = ""

        response = self._request(
            "POST",
            LOGIN_HANDLER_PATH,
            data=payload,
            headers={"Referer": self._url(LOGIN_SESSION_PATH)},
        )
        response.raise_for_status()
        if self._looks_like_login(response):
            self._authenticated = False
            self._authenticated_at = None
            raise AuthenticationError("router rejected the login or requested another login")

        # Some ipTIME firmware returns the session ID through JavaScript instead
        # of a standard Set-Cookie response header. Browsers execute this call;
        # requests.Session does not, so mirror that one cookie operation here.
        script_cookie = re.search(
            r"setCookie\(\s*(['\"])([^'\"\r\n;]+)\1\s*\)",
            response.text,
            flags=re.IGNORECASE,
        )
        if script_cookie is not None:
            session_id = script_cookie.group(2).strip()
            if session_id.lower().startswith(f"{SESSION_COOKIE_NAME}="):
                session_id = session_id.split("=", 1)[1]
            if not session_id:
                raise AuthenticationError("router returned an empty session cookie")
            self.session.cookies.set(
                SESSION_COOKIE_NAME,
                session_id,
                domain=urlparse(self.settings.router_url).hostname,
                path="/",
                secure=self.settings.router_url.lower().startswith("https://"),
            )

        if not any(
            cookie.name == SESSION_COOKIE_NAME for cookie in self.session.cookies
        ):
            raise AuthenticationError("router login did not provide a session cookie")

        main_frame = self._request(
            "GET",
            MAIN_FRAME_PATH,
            headers={"Referer": response.url},
        )
        main_frame.raise_for_status()
        if self._looks_like_login(main_frame):
            raise AuthenticationError("router session was not accepted by the main frame")

        self._authenticated = True
        self._authenticated_at = time.monotonic()
        LOG.info("Router session established")

    def _send_wol_once(self, mac: str) -> requests.Response:
        page = self._request(
            "GET",
            WOL_PAGE_PATH,
            headers={
                "Referer": self._url(
                    MAIN_FRAME_PATH
                )
            },
        )
        page.raise_for_status()
        if self._looks_like_login(page):
            return page

        frame_parser = WolFrameParser()
        frame_parser.feed(page.text)
        frame_parser.close()
        list_path = (
            urljoin(page.url, frame_parser.src)
            if frame_parser.src is not None
            else WOL_LIST_PATH
        )
        list_url = urlparse(self._url(list_path))
        router_url = urlparse(self.settings.router_url)
        if (list_url.scheme, list_url.netloc) != (router_url.scheme, router_url.netloc):
            raise BridgeError("router returned a cross-origin WOL iframe URL")

        listing = self._request(
            "GET",
            list_path,
            headers={"Referer": self._url(WOL_PAGE_PATH)},
        )
        listing.raise_for_status()
        if self._looks_like_login(listing):
            return listing

        parser = WolListParser()
        parser.feed(listing.text)
        parser.close()
        if parser.action is None:
            content_type = listing.headers.get("Content-Type", "unknown").split(";", 1)[0]
            LOG.warning(
                "Router WOL list diagnostics: path=%s content_type=%s bytes=%s "
                "forms=%s inputs=%s wake_fields=%s",
                urlparse(listing.url).path,
                content_type,
                len(listing.content),
                parser.form_count,
                parser.input_count,
                parser.wake_field_count,
            )
            raise BridgeError("router WOL list form was not found")
        action = urljoin(listing.url, parser.action)
        expected = self._url(WOL_PATH)
        if urlparse(action)._replace(query="", fragment="") != urlparse(expected):
            raise BridgeError("router returned an unexpected WOL endpoint")
        if mac not in parser.targets:
            raise BridgeError("target MAC is not registered in the router WOL list")

        response = self._request(
            "POST",
            WOL_PATH,
            data=[
                *parser.hidden_fields,
                ("wakeupchk", mac),
                ("act", "wake"),
            ],
            headers={
                "Origin": self.settings.router_url,
                "Referer": listing.url,
            },
        )
        LOG.info(
            "Router WOL response: path=%s status=%s bytes=%s",
            urlparse(response.url).path,
            response.status_code,
            len(response.content),
        )
        return response

    def wake(self, mac: str) -> None:
        with self._lock:
            session_age = (
                time.monotonic() - self._authenticated_at
                if self._authenticated_at is not None
                else None
            )
            if (
                not self._authenticated
                or session_age is None
                or session_age >= self.settings.session_ttl_seconds
            ):
                if self._authenticated:
                    LOG.info("Router session reached configured TTL; logging in again")
                self._authenticated = False
                self._authenticated_at = None
                self.login()

            response = self._send_wol_once(mac)
            response.raise_for_status()
            if not self._looks_like_login(response):
                return

            # Retry only after a response conclusively indicates an expired session.
            LOG.info("Router session expired; logging in again")
            self._authenticated = False
            self._authenticated_at = None
            self.login()
            response = self._send_wol_once(mac)
            response.raise_for_status()
            if self._looks_like_login(response):
                self._authenticated = False
                self._authenticated_at = None
                raise AuthenticationError("router session was not accepted after re-login")


class BridgeService:
    def __init__(self, settings: Settings, client: IptimeClient | None = None):
        self.settings = settings
        self.client = client or IptimeClient(settings)
        self._last_wake: dict[str, float] = {}
        self._lock = threading.Lock()

    def authorized(self, authorization: str | None) -> bool:
        prefix = "Bearer "
        if not authorization or not authorization.startswith(prefix):
            return False
        return hmac.compare_digest(authorization[len(prefix) :], self.settings.api_token)

    def wake(self, alias: str) -> None:
        mac = self.settings.targets.get(alias)
        if mac is None:
            raise KeyError(alias)

        with self._lock:
            now = time.monotonic()
            last = self._last_wake.get(alias)
            if last is not None and now - last < self.settings.cooldown_seconds:
                remaining = self.settings.cooldown_seconds - (now - last)
                raise BridgeError(f"target cooldown active; retry in {remaining:.1f} seconds")
            self.client.wake(mac)
            self._last_wake[alias] = time.monotonic()


class ApiHandler(BaseHTTPRequestHandler):
    service: BridgeService
    server_version = "ipTIME-WOL-Bridge"
    sys_version = ""

    def log_message(self, format: str, *args: Any) -> None:
        LOG.info("API %s - %s", self.address_string(), format % args)

    def _json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._json(HTTPStatus.OK, {"status": "ok"})
            return
        self._json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if not self.service.authorized(self.headers.get("Authorization")):
            self._json(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized"})
            return

        match = re.fullmatch(r"/wake/([a-z0-9][a-z0-9_-]{0,63})", self.path)
        if not match:
            self._json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
            return

        alias = match.group(1)
        try:
            self.service.wake(alias)
        except KeyError:
            self._json(HTTPStatus.NOT_FOUND, {"error": "unknown_target"})
        except CaptchaRequired as exc:
            LOG.warning("WOL rejected for %s: CAPTCHA required", alias)
            self._json(HTTPStatus.CONFLICT, {"error": "captcha_required", "message": str(exc)})
        except AuthenticationError as exc:
            LOG.warning("WOL rejected for %s: authentication failed", alias)
            self._json(HTTPStatus.BAD_GATEWAY, {"error": "authentication_failed", "message": str(exc)})
        except BridgeError as exc:
            LOG.warning("WOL failed for %s: %s", alias, exc)
            status = HTTPStatus.TOO_MANY_REQUESTS if "cooldown" in str(exc) else HTTPStatus.BAD_GATEWAY
            self._json(status, {"error": "bridge_error", "message": str(exc)})
        except requests.HTTPError as exc:
            status = exc.response.status_code if exc.response is not None else "unknown"
            LOG.warning("WOL failed for %s: router HTTP %s", alias, status)
            self._json(HTTPStatus.BAD_GATEWAY, {"error": "router_http_error"})
        except Exception:
            LOG.exception("Unexpected WOL failure for %s", alias)
            self._json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "internal_error"})
        else:
            LOG.info("WOL request accepted for target %s", alias)
            self._json(HTTPStatus.OK, {"status": "accepted", "target": alias})


def load_settings(path: str | os.PathLike[str] = "/data/options.json") -> Settings:
    with Path(path).open("r", encoding="utf-8") as handle:
        return Settings.from_mapping(json.load(handle))


def main() -> None:
    logging.basicConfig(
        level=os.getenv("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    settings_path = os.getenv("OPTIONS_PATH", "/data/options.json")
    settings = load_settings(settings_path)
    ApiHandler.service = BridgeService(settings)
    server = ThreadingHTTPServer(("0.0.0.0", 8787), ApiHandler)
    LOG.info("ipTIME WOL Bridge listening on port 8787 with %d target(s)", len(settings.targets))
    server.serve_forever()


if __name__ == "__main__":
    main()
