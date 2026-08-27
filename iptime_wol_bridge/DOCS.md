# ipTIME WOL Bridge

This app logs in to a remote ipTIME management page, keeps the session cookie
in memory, and submits WOL requests only for configured targets.

## Installation as a local app

1. Copy the `iptime_wol_bridge` directory into `/addons` on Home Assistant OS.
2. Open **Settings → Apps → App store**, open the menu, and select **Check for updates**.
3. Install **ipTIME WOL Bridge** from **Local apps**.
4. Configure the options, save, and start the app.

The API port is deliberately not mapped to the HAOS host. Home Assistant Core
can call it over the internal app network using the local app hostname:
`local-iptime-wol-bridge`.

## Options

- `router_url`: Base URL only, for example `https://router.example.com`.
- `username` / `password`: ipTIME administrator credentials.
- `api_token`: Random value with at least 24 characters.
- `verify_ssl`: Keep enabled for a publicly trusted or otherwise valid certificate.
- `session_ttl_seconds`: Defaults to 540 seconds, causing a proactive login one
  minute before a 10-minute router session expires.
- `targets`: Allow-list of aliases and colon-separated MAC addresses.

Credentials and session cookies are never included in normal application logs.
The session cookie is kept only in memory and disappears when the app stops.

## Home Assistant configuration

Add to `/config/secrets.yaml`:

```yaml
iptime_bridge_authorization: "Bearer REPLACE_WITH_THE_SAME_RANDOM_API_TOKEN"
```

Add to `/config/configuration.yaml`:

```yaml
rest_command:
  iptime_wake:
    url: "http://local-iptime-wol-bridge:8787/wake/{{ target }}"
    method: POST
    headers:
      Authorization: !secret iptime_bridge_authorization
    timeout: 20
```

Example script:

```yaml
script:
  wake_company_pc:
    alias: "회사 PC 켜기"
    mode: single
    sequence:
      - action: rest_command.iptime_wake
        data:
          target: office_pc
        response_variable: result
      - if:
          - condition: template
            value_template: "{{ result.status != 200 }}"
        then:
          - action: persistent_notification.create
            data:
              title: "ipTIME WOL 실패"
              message: "중계 서비스 응답: {{ result.status }} / {{ result.content }}"
```

After editing `configuration.yaml`, validate the configuration and restart Home
Assistant. Do not expose port 8787 to the internet.

## CAPTCHA

If ipTIME enables CAPTCHA, the app returns HTTP 409 and does not attempt to
solve or bypass it. Log in interactively to clear the condition, or use a
policy-approved alternative.
