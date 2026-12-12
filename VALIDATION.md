# v0.4.1 validation

Version 0.4.1 uses the runtime code and tests from [Build A](https://github.com/chinedu40/enphase-iq-battery-local-control/commit/a17cfd5b243737e5609e36e9313674c51b861693). The suite passed **380 tests and 11 subtests** with Python 3.14.2 and Home Assistant 2026.10.2, with external sockets blocked and 95% statement coverage. Ruff lint and formatting checks passed.

## Scheduler-read fallback

Tests exercise the malformed `HTTP/1.1 0` status line reported for `GET /ivp/sc/sched`. Only that scheduler GET can use the tolerant reader after the normal client's bad-status-line error. The reader accepts exactly `HTTP/1.1 0` or `HTTP/1.1 0 ` (trailing space, as sent by D8.3.5427) or a normally formed HTTP status, retains status/error handling and scheduler schema validation, and rejects other malformed replies.

Coverage includes certificate mismatch before request bytes are sent, normal TLS verification without a pin, response time and size bounds, malformed and ambiguous HTTP framing, truncated responses, and chunked bodies. Debug errors contain fixed categories rather than response text or request credentials. Other local paths and cloud requests cannot use this fallback. If a command acknowledgement cannot be parsed, the controller reads back the mode and sends no further command.

MediaArtsDad tested the original change on a D8.3.5427 gateway and reported successful mode readback after each command. The stricter reader in this PR has been exercised with simulated responses. [Hardware test on PR #2](https://github.com/chinedu40/enphase-iq-battery-local-control/pull/2#issuecomment-6970103691)

## Automatic JWT compatibility and error reporting

Build A (`0.4.1rc2`) uses `Accept: */*` for sign-in and token retrieval. It keeps the existing Home Assistant session across both calls. The login still sends form data, and the token call still sends JSON. The code accepts a compact JWT or a single JSON string containing it, including a 180-day token. The expiry and audience checks and the authenticated reads against the pinned gateway remain in place.

On 10 December 2026, Edwinver confirmed that Automatic reconfiguration succeeded on Home Assistant 2026.11 with **Remember credentials** disabled. The charge sensor reported the correct state of charge and the token showed over five months remaining. The test covered reconfiguration. Scheduled renewal has separate automated coverage. [Issue #3 retest](https://github.com/chinedu40/enphase-iq-battery-local-control/issues/3#issuecomment-7597533163)

Tests simulate HTTP 406 separately at login and token retrieval to check the displayed step and status. The earlier failure on the affected account produced a generic message, so its original HTTP status is unknown. The form excludes response bodies, account identifiers, credentials and tokens.

## Retained controls and authentication protections

Home Assistant config-entry, entity and switch-service tests retain mutually exclusive switching, active-switch off returning to Zero Net, existing entity identities, mode readback, and no command replay after reconnect or uncertain writes. Restrict discharge still requires the verified No Discharge label at mode 4 without disabling the three established modes when that optional capability is absent.

Certificate review, manual and automatic setup, opt-in renewal, failure backoff, concurrent renewal coalescing and redacted diagnostics remain covered. Setup, renewal, reload and unload do not issue battery mode commands. A failed replacement token leaves the saved working token intact.

## Installation checks

The isolated Home Assistant 2026.11.0 Marketplace checks use mocked GitHub metadata and downloads with external sockets blocked. They exercise a fresh install and an upgrade from v0.4.0, including component discovery, configuration and switch imports, translations and preservation of a saved integration entry and entity identifiers. [Testing instructions](TESTING.md)
