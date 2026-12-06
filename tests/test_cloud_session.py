"""Verify cloud cookie scope and lifetime with in-memory data and no network calls."""

import asyncio
from http.cookies import SimpleCookie

import pytest
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from yarl import URL

from custom_components.enphase_local_control import cloud_session
from custom_components.enphase_local_control.cloud_auth import CloudInvalidAuth

LOGIN = URL("https://enlighten.enphaseenergy.com/login/login.json")
TOKEN = URL("https://entrez.enphaseenergy.com/tokens")
SERIAL = "123456789012"


async def test_overlapping_cloud_attempts_isolate_accounts_and_preserve_cookie_scope(
    hass, monkeypatch
):
    shared = async_get_clientsession(hass)
    shared.cookie_jar.update_cookies(
        SimpleCookie("existing=other; Domain=enphaseenergy.com; Path=/; Secure"), LOGIN
    )
    ready = asyncio.Event()
    seen = []

    async def exchange(session, account, password, serial):
        seen.append(session)
        assert session is not shared
        assert session.connector is shared.connector
        assert session.headers == shared.headers
        assert not session.cookie_jar.filter_cookies(LOGIN)
        assert not session.cookie_jar.filter_cookies(TOKEN)
        for value in (
            f"cross={account}; Domain=enphaseenergy.com; Path=/; Secure",
            "host=only; Path=/; Secure",
            "path=only; Domain=enphaseenergy.com; Path=/login; Secure",
        ):
            session.cookie_jar.update_cookies(SimpleCookie(value), LOGIN)
        if len(seen) == 2:
            ready.set()
        await ready.wait()
        token_cookies = session.cookie_jar.filter_cookies(TOKEN)
        assert set(token_cookies) == {"cross"}
        assert token_cookies["cross"].value == account
        return "synthetic-" + account

    monkeypatch.setattr(cloud_session, "exchange_gateway_token", exchange)
    assert await asyncio.gather(
        cloud_session.request_gateway_token(hass, "first", "fixture", SERIAL),
        cloud_session.request_gateway_token(hass, "second", "fixture", SERIAL),
    ) == ["synthetic-first", "synthetic-second"]
    assert seen[0] is not seen[1]
    assert all(session.closed and not len(session.cookie_jar) for session in seen)
    assert set(shared.cookie_jar.filter_cookies(TOKEN)) == {"existing"}
    assert not shared.closed


@pytest.mark.parametrize("error", [CloudInvalidAuth("Rejected"), asyncio.CancelledError()])
async def test_cloud_exchange_detaches_after_failure_or_cancellation(hass, monkeypatch, error):
    shared = async_get_clientsession(hass)
    seen = []

    async def exchange(session, *args):
        seen.append(session)
        session.cookie_jar.update_cookies(SimpleCookie("transient=data"), LOGIN)
        raise error

    monkeypatch.setattr(cloud_session, "exchange_gateway_token", exchange)
    with pytest.raises(type(error)):
        await cloud_session.request_gateway_token(hass, "test", "fixture", SERIAL)
    assert len(seen) == 1
    assert seen[0].closed
    assert len(seen[0].cookie_jar) == 0
    assert not shared.closed
