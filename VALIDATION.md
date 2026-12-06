# v0.4.1 candidate validation

The original candidate at `396df72` passed 365 tests and 11 subtests with Python 3.14.2 and Home Assistant 2026.10.2. Its statement coverage was 95%. The automated tests block external sockets and use simulated responses.

Build A passed **380 tests and 11 subtests** with network sockets blocked, 95% statement coverage, Ruff lint and formatting checks, and the isolated Home Assistant 2026.11.0 Marketplace installation check.

Build B passed **383 tests and 11 subtests** with network sockets blocked, 95% statement coverage, and Ruff lint and formatting checks. The isolated Home Assistant 2026.11.0 Marketplace install verified all 20 component files.

## Scheduler-read fallback

Tests exercise the malformed `HTTP/1.1 0` status line reported for `GET /ivp/sc/sched`. Only that scheduler GET can use the tolerant reader after the normal client's bad-status-line error. The reader accepts the exact zero-status line or a normally formed HTTP status, retains status/error handling and scheduler schema validation, and rejects other malformed replies.

Coverage includes certificate mismatch before request bytes are sent, normal TLS verification without a pin, response time and size bounds, malformed and ambiguous HTTP framing, truncated responses, and chunked bodies. Debug errors contain fixed categories rather than response text or request credentials. Other local paths and cloud requests cannot use this fallback. A POST acknowledgement parsing failure never causes a second POST; controller readback reconciles the outcome.

## Automatic JWT compatibility and error reporting

Build A (`0.4.1rc2`) uses `Accept: */*` for sign-in and token retrieval. It keeps the existing Home Assistant session across both calls. The login still sends form data, and the token call still sends JSON. The code accepts a compact JWT or a single JSON string containing it, including a 180-day token. The expiry and audience checks and the authenticated reads against the pinned gateway remain in place.

Build B (`0.4.1rc3`) keeps A's headers and error messages. Each cloud authentication attempt now starts with a fresh cookie jar. Tests exercise overlapping accounts, which cookies the HTTPS token host may receive and cleanup on success, failure or cancellation.

Tests exercise the two cloud steps separately. A simulated HTTP 406 can occur at either step, and previously both failures produced the same generic setup error. A 406 has never been observed from the affected Home Assistant installation. Safe error messages do not include response bodies, identifiers, credentials or tokens.

[The reporter](https://github.com/chinedu40/enphase-iq-battery-local-control/issues/3#issuecomment-7455849931) tested the original candidate and confirmed manual JWT access worked. Automatic sign-in failed with the same gateway serial that worked in the standalone script. The exact cause is still unknown.

## Retained controls and authentication protections

Home Assistant config-entry, entity and switch-service tests retain mutually exclusive switching, active-switch off returning to Zero Net, existing entity identities, mode readback, and no command replay after reconnect or uncertain writes. Restrict discharge still requires the verified No Discharge label at mode 4 without disabling the three established modes when that optional capability is absent.

Certificate review, manual and automatic setup, opt-in renewal, failure backoff, concurrent renewal coalescing and redacted diagnostics remain covered. Setup, renewal, reload and unload do not issue battery mode commands. A failed replacement token leaves the saved working token intact.

## Limits and outstanding acceptance

Local tests do not sign in to Enphase or send a command to a live gateway. The new builds need an affected-account retest before issue #3 can be marked resolved. See [the test instructions](TESTING.md).

The Marketplace check uses Home Assistant 2026.11.0, mocked GitHub metadata and downloads, and blocked network I/O. It checks the installed component files, config flow, switch imports and translations in an isolated Home Assistant configuration.
