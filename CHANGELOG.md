# Changelog

## 0.4.1 — unreleased

- Adapt the compatibility fix from PR #2 for gateways that return the exact malformed status line `HTTP/1.1 0` on `GET /ivp/sc/sched`. Commands keep the normal HTTP transport and are never replayed.
- Tighten response framing and aggregate size limits, and log only safe error categories and numeric status.
- Accept a raw gateway JWT or a single JSON-string wrapper, including 180-day tokens. Use text negotiation for the token endpoint while keeping JSON for login.
- Distinguish malformed login replies, unsupported token formats, expired tokens and wrong-gateway audiences using fixed, credential-free setup errors.
- Keep expiry, audience, certificate pin and authenticated gateway-read validation.

## 0.4.0

First public release of **Enphase IQ Battery Local Control**.

- Install as a custom integration in Home Assistant Marketplace or HACS.
- Switch between Charge from grid, Discharge to grid, Restrict discharge, and Zero Net. Restrict discharge uses the gateway's verified No Discharge mode.
- Preserve earlier installations' existing entities, saved certificate, and authentication settings.
- Set up using Enphase account sign-in or a manual gateway JWT, with optional remembered credentials for renewal.
