# Test Automatic authentication before release

The first 0.4.1 test build worked with the reporter's manual token. Automatic sign-in still failed. These follow-up builds are for [issue #3](https://github.com/chinedu40/enphase-iq-battery-local-control/issues/3). The issue comment links to the ZIP for each exact commit.

| Build | What it tests |
| --- | --- |
| A · `0.4.1rc2` | Both cloud requests accept the server's default response type (`Accept: */*`). They use Home Assistant's shared session. The form identifies the failing step and reports the HTTP status when available. |
| B · `0.4.1rc3` | Same request headers and diagnostics as A. A fresh cookie jar is used for each sign-in and token exchange, including opt-in renewal. |

## Try build A first

1. Back up your Home Assistant configuration and the installed `/config/custom_components/enphase_local_control` folder. Keep the existing integration entry.
2. Extract build A. Replace the installed `enphase_local_control` folder with the one under `custom_components` in the ZIP. Restart Home Assistant, then check for **0.4.1rc2** in the integration diagnostics.
3. Select **Reconfigure → Automatic**, leave **Remember credentials** off, and try once with the same account and gateway. Check whether the integration connects and its battery charge sensor can be read. No battery switch or mode change is needed.
4. If A succeeds, stop. Report the build and the result. If it fails, record the exact setup message and cancel reconfiguration. A failed attempt leaves the saved JWT in place.

Build B is an optional comparison if A still fails and a session comparison is useful. Keep the account and settings the same. Install B as above, verify **0.4.1rc3**, then try once. If the service asks for MFA, rejects credentials, rate-limits the account, or reports a temporary server failure, stop and report the result before another attempt. Stop as well if the gateway certificate needs review. A different result between builds is a lead because service conditions can also change between attempts. To roll back either build, restore your backed-up component folder and restart Home Assistant.

For public reports, the build, step and displayed error are enough. To compare the standalone script, share whether each call used `data=` or `json=`, any explicit `Accept` setting and how the token was extracted. Remove all values identifying the gateway or account. Keep passwords, cookies, session IDs, JWTs, raw requests and responses private.

## Developer checks

Use Python 3.14.2 or newer in a clean virtual environment. Run these checks from the repository root.

```sh
python -m pip install -r requirements-test.txt
python -m pytest
ruff check .
ruff format --check .
```

The suite blocks external sockets. Tests exercise scheduler reads, login and token errors, response parsing, credential handling and mode control. The earlier gateway issue can be checked with a working manual JWT by reading the scheduler and mode sensors. Authentication testing does not require a battery command.
