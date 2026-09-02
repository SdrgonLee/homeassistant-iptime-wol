# Changelog

## 0.1.7

- Parse ipTIME's JavaScript `setCookie(...)` login response and install the
  `efm_session_id` cookie in the in-memory HTTP session.
- Reject false-positive logins that never provide an authenticated session cookie.

## 0.1.6

- Initialize the authenticated router `main_frame` before opening the WOL pages.
- Log only non-sensitive response structure when a firmware WOL form cannot be parsed.

## 0.1.5

- Discover the WOL list iframe URL from the router page instead of relying only on a fixed firmware path.
- Select the form containing `wakeupchk` when a firmware page contains multiple forms.
- Accept upper/lower-case form field names and hyphen-separated MAC values.
- Suppress the expected urllib3 warning when TLS verification is explicitly disabled.

## 0.1.4

- Load the WOL management page and list iframe before submitting a wake request.
- Verify the configured MAC is registered in the router's WOL form.
- Submit router-provided hidden fields and use the iframe URL as Referer.
- Log a non-sensitive WOL response summary for diagnostics.

## 0.1.3

- Bootstrap a new ipTIME HTTP session at `/` before requesting the login form.
- Fix empty login responses from routers that require the initial root request.

## 0.1.2

- Fix HAOS `/data/options.json` permissions while keeping the service unprivileged.
- Copy options to memory-backed `/tmp` with mode 0400, then drop to `nobody`.

## 0.1.1

- Accept both colon- and hyphen-separated MAC addresses in the app options.
- Accept uppercase target aliases and normalize them internally.

## 0.1.0

- Initial local HAOS app.
- Automatic ipTIME login and in-memory cookie session.
- Allow-listed WOL endpoints with bearer authentication and cooldown.
- Single re-login retry only after a confirmed expired-session response.
- Proactive re-login after a configurable session TTL (540 seconds by default).
