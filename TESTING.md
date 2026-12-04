# Test the 0.4.1 candidate before merge

## Automated checks

Use an isolated Python **3.14.2 or later** environment from the candidate source directory:

```sh
python3.14 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-test.txt
python -m pytest
ruff check .
ruff format --check .
```

Installing dependencies requires network access. The pytest configuration blocks network sockets during the suite, so the tests cannot authenticate to Enphase or command a real battery.

For the two compatibility areas specifically:

```sh
python -m pytest tests/test_status_zero.py tests/test_cloud_auth.py tests/test_config_flow.py
```

Run the full suite as well before merge. Inspect the change against the release baseline and confirm that the integration domain and existing entity identifiers remain unchanged. A passing simulated test is not a live-device acceptance result.

## Install the candidate for a supervised test

Download the [candidate branch ZIP](https://github.com/chinedu40/enphase-iq-battery-local-control/archive/refs/heads/fix/gateway-compatibility-and-jwt-setup.zip). This is a branch build, not the published release.

1. Preserve a copy of `/config/custom_components/enphase_local_control` and your Home Assistant configuration.
2. Extract the ZIP and copy its `custom_components/enphase_local_control` folder over the existing component folder. Keep the existing integration entry.
3. Restart Home Assistant, then confirm the integration version is **0.4.1** in its downloaded diagnostics.
4. Continue with the read-only checks below. To roll back, restore the previous component folder and restart Home Assistant.

## Optional supervised read-only acceptance

These checks have not been performed for this candidate. Use a separate test Home Assistant installation where practical. Installing a candidate, restarting Home Assistant and signing into an Enphase account are separate operator actions; running the automated checks does none of them.

1. Preserve the existing integration files and configuration before installing a test candidate. Do not select a battery mode to validate installation.
2. With the gateway's certificate verified and a working manual JWT, check that the scheduler and mode sensors can be read on the affected firmware. Record whether the scheduler-read fallback was used. Confirm that no battery mode command was sent.
3. If testing Automatic authentication is authorised, make one sign-in attempt. Check successful local gateway validation or the specific displayed failure category. Retain Manual authentication if MFA/browser verification is required.
4. Record the integration version, Home Assistant version, gateway firmware and the credential-safe error category. Share a sanitized script only after removing account details, passwords, session IDs, gateway/site identifiers and JWTs. Do not post raw HTTP bodies or authorization headers.

If the Automatic attempt still fails, the new category narrows the next investigation. It does not justify disabling certificate checks, relaxing audience/expiry validation, repeatedly attempting account login, or changing battery modes. A successful reporter retest is needed before calling issue #3 resolved.
