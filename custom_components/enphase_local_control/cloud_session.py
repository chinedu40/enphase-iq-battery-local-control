"""Isolate the two-request cloud exchange from other accounts and local gateway traffic."""

from homeassistant.core import HomeAssistant
from homeassistant.helpers.aiohttp_client import async_create_clientsession

from .cloud_auth import request_gateway_token as exchange_gateway_token


async def request_gateway_token(
    hass: HomeAssistant, username: str, password: str, serial: str
) -> str:
    """Use one fresh cookie jar per attempt and leave HA's HTTPS connector open."""
    session = async_create_clientsession(hass, auto_cleanup=False)
    try:
        return await exchange_gateway_token(session, username, password, serial)
    finally:
        session.cookie_jar.clear()
        session.detach()
