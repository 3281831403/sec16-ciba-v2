"""Public acceptance tests for CIBA backchannel authentication."""

from __future__ import annotations

import pytest

from cibav2 import (
    STAGES,
    apply_callback,
    begin,
    compile_client,
    issue,
    poll_token,
    profile,
    run_ciba,
)


def doc(**over):
    raw = {
        "client_id": "client-a",
        "methods": ["poll"],
        "scopes": ["read:orders", "write:orders"],
        "interval": 20,
        "max_expiry": 300,
        "require_binding": False,
    }
    raw.update(over)
    return {"client": raw}


def request(**over):
    raw = {"login_hint": "user01", "scope": ["read:orders"], "binding_message": "confirm-1234"}
    raw.update(over)
    return raw


def parsed(**over):
    return compile_client(doc(**over))


def started(ledger, now=1000, request_over=None, **over):
    return begin(parsed(**over), request(**(request_over or {})), ledger, now)


def test_poll_interval_applies_between_polls():
    ledger = {}
    begun = started(ledger)
    assert poll_token(begun, ledger, begun["auth_req_id"], "client-a", 1000)["state"] == "polled"
    assert poll_token(begun, ledger, begun["auth_req_id"], "client-a", 1020)["state"] == "polled"
    assert poll_token(begun, ledger, begun["auth_req_id"], "client-a", 1019)["reason"] == "slow_down"


def test_poll_expiry_edge_is_inclusive():
    ledger = {}
    begun = started(ledger)
    assert poll_token(begun, ledger, begun["auth_req_id"], "client-a", 1000)["state"] == "polled"
    assert poll_token(begun, ledger, begun["auth_req_id"], "client-a", 1300)["state"] == "polled"


def test_binding_message_is_required_when_configured():
    ledger = {}
    state = started(ledger, require_binding=True, request_over={"binding_message": None})
    assert state["state"] == "skipped" and state["reason"] == "binding"
    assert ledger == {}


def test_callback_repeat_is_idempotent():
    ledger = {}
    begun = started(ledger)
    first = apply_callback(parsed(), ledger, begun["auth_req_id"], "approved", 1000)
    assert first["state"] == "decided" and first["idempotent"] is False
    second = apply_callback(parsed(), ledger, begun["auth_req_id"], "approved", 1000)
    assert second["state"] == "decided" and second["idempotent"] is True


def test_token_response_shape():
    ledger = {}
    token = run_ciba(doc(), request(), ledger, "approved", 1000)
    assert token["state"] == "issued" and token["stages"] == list(STAGES)
    assert token["token_type"] == "Bearer" and token["expires_in"] == 300
    assert set(token) == {
        "state",
        "stage",
        "stages",
        "access_token",
        "token_type",
        "expires_in",
        "scope",
        "auth_req_id",
    }