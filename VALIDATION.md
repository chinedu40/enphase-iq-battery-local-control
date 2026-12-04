# v0.4.1 candidate validation

This candidate has been tested locally with Python 3.14.2 and Home Assistant 2026.10.2 using simulated gateway and cloud responses. The reviewed candidate suite passed **365 tests and 11 subtests**. Statement coverage was **95%**. Ruff lint and format checks passed. Tests block network sockets; the result establishes the simulated cases below, not compatibility with every gateway or a successful live account login.

## Scheduler-read fallback

Tests exercise the malformed `HTTP/1.1 0` status line reported for `GET /ivp/sc/sched`. Only that scheduler GET can use the tolerant reader after the normal client's bad-status-line error. The reader accepts the exact zero-status line or a normally formed HTTP status, retains status/error handling and scheduler schema validation, and rejects other malformed replies.

Coverage includes certificate mismatch before request bytes are sent, normal TLS verification without a pin, response time and size bounds, malformed and ambiguous HTTP framing, truncated responses, and chunked bodies. Debug errors contain fixed categories rather than response text or request credentials. Other local paths and cloud requests cannot use this fallback. A POST acknowledgement parsing failure never causes a second POST; controller readback reconciles the outcome.

## Automatic JWT compatibility and error reporting

The token endpoint requests plain text; login continues to request JSON. Regression tests accept raw JWTs and exactly one JSON string containing a JWT, including a 180-day token. They reject JSON objects, arrays, nested string wrappers and malformed token contents. Existing finite future-expiry and audience checks remain in place, followed by the existing pinned local gateway checks before a candidate token is accepted or saved.

Setup reports separate, fixed messages for an unreadable login response, unsupported token format, expired token and wrong gateway audience. Allowlisted stage/reason categories contain no account names, passwords, session identifiers, gateway serials, token values or raw response text. Invalid expiry metadata and legacy errors retain a safe generic fallback. MFA/browser-required sign-in continues to use Manual authentication. Cloud session handling has not changed.

These tests demonstrate a response-format compatibility gap and the proposed handling. They do **not** establish the cause of [issue #3](https://github.com/chinedu40/enphase-iq-battery-local-control/issues/3): the failing automatic response and the reporter's sanitized working script are not available, and the candidate has not been tested with that account.

## Retained controls and authentication protections

Home Assistant config-entry, entity and switch-service tests retain mutually exclusive switching, active-switch off returning to Zero Net, existing entity identities, mode readback, and no command replay after reconnect or uncertain writes. Restrict discharge still requires the verified No Discharge label at mode 4 without disabling the three established modes when that optional capability is absent.

Certificate review, manual and automatic setup, opt-in renewal, failure backoff, concurrent renewal coalescing and redacted diagnostics remain covered. Setup, renewal, reload and unload do not issue battery mode commands. A failed replacement token leaves the saved working token intact.

## Limits and outstanding acceptance

No live Home Assistant installation, gateway command or Enphase account sign-in was performed for this candidate. Automated tests cannot prove that the affected firmware or reporter's account behaves identically to the simulated responses. Supervised read-only checks on the affected systems remain useful before claiming those reports are resolved; see [TESTING.md](TESTING.md).

The candidate also passed an isolated Home Assistant 2026.11.0 Marketplace installation check using a GitHub-shaped archive of the local candidate tree, mocked GitHub metadata/downloads and blocked network I/O. Marketplace detected and installed the integration, all 19 component files matched, and the loader imported the installed component, config flow and switches. This does not constitute deployment to a user's running Home Assistant.
