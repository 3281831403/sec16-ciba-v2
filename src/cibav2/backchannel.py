"""CIBA backchannel authentication endpoint.

Stages advance in order: client policy parse, authentication begin, token
polling, authentication callback, token issue.  A pending request refuses to
issue until a callback approves it, and a refused stage never rewrites the
ledger entry it was checking.
"""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid ciba request"
STAGES = ("parse", "begin", "poll", "decide", "issue")
METHODS = ("poll", "ping")
OUTCOMES = ("approved", "denied")
AUTH_REQ = "urn:ietf:params:oauth:auth_req_id:"
LOGIN = re.compile(r"^[a-z0-9][a-z0-9._-]{2,63}$")
IDT = re.compile(r"^[^\s]{16,128}$")
BINDING = re.compile(r"^[\x20-\x7e]{1,80}$")
SCOPE = re.compile(r"^[a-z][a-z0-9:._-]{2,31}$")
CLIENT = re.compile(r"^[a-z][a-z0-9._-]{2,31}$")
MIN_INTERVAL = 5
MAX_INTERVAL = 60
MIN_EXPIRY = 60
MAX_EXPIRY = 600
MAX_LEDGER = 32


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _object(value, required, optional=()):
    if not isinstance(value, dict):
        _fail()
    if not set(required) <= set(value) <= set(required) | set(optional):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "accepted": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "accepted": False,
        "reason": reason,
    }


def profile():
    """Report the stage order and the numeric envelopes of the endpoint."""
    return {
        "stages": list(STAGES),
        "methods": list(METHODS),
        "interval": [MIN_INTERVAL, MAX_INTERVAL],
        "expiry": [MIN_EXPIRY, MAX_EXPIRY],
        "ledger": MAX_LEDGER,
    }


def compile_client(document):
    """Validate the client registration that drives every later stage."""
    if not isinstance(document, dict) or set(document) != {"client"}:
        _fail()
    raw = _exact(
        document["client"],
        ("client_id", "methods", "scopes", "interval", "max_expiry", "require_binding"),
    )
    client_id = _text(raw["client_id"], 32)
    if CLIENT.match(client_id) is None:
        _fail()
    methods = []
    for item in _items(raw["methods"], 1, 2):
        if item not in METHODS or item in methods:
            _fail()
        methods.append(item)
    scopes = []
    for item in _items(raw["scopes"], 1, 4):
        text = _text(item, 32)
        if SCOPE.match(text) is None or text in scopes:
            _fail()
        scopes.append(text)
    interval = _int(raw["interval"], MIN_INTERVAL, MAX_INTERVAL)
    expiry = _int(raw["max_expiry"], MIN_EXPIRY, MAX_EXPIRY)
    if not isinstance(raw["require_binding"], bool):
        _fail()
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": list(STAGES[:1]),
        "client_id": client_id,
        "methods": methods,
        "scopes": scopes,
        "interval": interval,
        "max_expiry": expiry,
        "require_binding": raw["require_binding"],
    }


def begin(parsed, request, ledger, now):
    """Register a pending backchannel authentication request."""
    if parsed.get("state") != "parsed":
        return parsed
    if not isinstance(ledger, dict) or len(ledger) > MAX_LEDGER:
        _fail()
    body = _object(
        request,
        ("scope",),
        ("login_hint", "id_token_hint", "binding_message", "requested_expiry"),
    )
    stamp = _int(now, 0, 10 ** 9)
    if ("login_hint" in body) == ("id_token_hint" in body):
        _fail()
    if "login_hint" in body:
        hint = _text(body["login_hint"], 64)
        if LOGIN.match(hint) is None:
            _fail()
    else:
        hint = _text(body["id_token_hint"], 128, 16)
        if IDT.match(hint) is None:
            _fail()
    binding = body.get("binding_message")
    if binding is None:
        if parsed["require_binding"]:
            return _skip("begin", "binding")
    else:
        if BINDING.match(_text(binding, 80)) is None:
            _fail()
    if "requested_expiry" in body:
        expiry = _int(body["requested_expiry"], MIN_EXPIRY, MAX_EXPIRY)
    else:
        expiry = parsed["max_expiry"]
    scopes = []
    for item in _items(body["scope"], 1, 4):
        text = _text(item, 32)
        if SCOPE.match(text) is None or text in scopes:
            _fail()
        if text not in parsed["scopes"]:
            return _skip("begin", "scope")
        scopes.append(text)
    material = "\n".join([parsed["client_id"], hint, " ".join(scopes), str(expiry)])
    digest = hashlib.sha256(material.encode("ascii")).hexdigest()[:32]
    auth_req_id = AUTH_REQ + digest
    if auth_req_id in ledger:
        return _skip("begin", "duplicate")
    if len(ledger) >= MAX_LEDGER:
        return _skip("begin", "full")
    entry = {
        "client_id": parsed["client_id"],
        "state": "pending",
        "expires_at": stamp + expiry,
        "next_poll": stamp,
        "polls": 0,
        "interval": parsed["interval"],
        "used": False,
        "scope": list(scopes),
        "binding": binding,
    }
    ledger[auth_req_id] = entry
    state = dict(parsed)
    state.update(
        {
            "state": "begun",
            "stage": "begin",
            "stages": list(STAGES[:2]),
            "auth_req_id": auth_req_id,
            "entry": entry,
            "ledger": ledger,
            "now": stamp,
            "expires_at": entry["expires_at"],
        }
    )
    return state


def poll_token(begun, ledger, auth_req_id, client_id, now):
    """Poll one pending request, honouring the interval between polls."""
    if begun.get("state") != "begun":
        return begun
    if not isinstance(ledger, dict) or len(ledger) > MAX_LEDGER:
        _fail()
    identifier = _text(auth_req_id, 128)
    client = _text(client_id, 32)
    if CLIENT.match(client) is None:
        _fail()
    entry = ledger.get(identifier)
    if entry is None:
        return _skip("poll", "unknown")
    stamp = _int(now, 0, 10 ** 9)
    if entry["client_id"] != client:
        return _skip("poll", "client")
    if stamp > entry["expires_at"]:
        return _skip("poll", "expired")
    if entry["state"] == "denied":
        return _skip("poll", "denied")
    if entry["polls"] > 0 and stamp < entry["next_poll"]:
        return _skip("poll", "slow_down")
    entry["polls"] += 1
    entry["next_poll"] = stamp + entry["interval"]
    state = dict(begun)
    state.update(
        {
            "state": "polled",
            "stage": "poll",
            "stages": list(STAGES[:3]),
            "now": stamp,
            "entry": entry,
        }
    )
    return state


def apply_callback(parsed, ledger, auth_req_id, outcome, now):
    """Apply the authentication outcome once, idempotently for a repeat."""
    if parsed.get("state") != "parsed":
        return parsed
    if not isinstance(ledger, dict) or len(ledger) > MAX_LEDGER:
        _fail()
    identifier = _text(auth_req_id, 128)
    if outcome not in OUTCOMES:
        _fail()
    entry = ledger.get(identifier)
    if entry is None:
        return _skip("decide", "unknown")
    stamp = _int(now, 0, 10 ** 9)
    if stamp > entry["expires_at"]:
        return _skip("decide", "expired")
    if entry["state"] == outcome:
        return {
            "state": "decided",
            "stage": "decide",
            "stages": list(STAGES[:4]),
            "outcome": outcome,
            "entry": entry,
            "auth_req_id": identifier,
            "idempotent": True,
        }
    if entry["state"] != "pending":
        return _skip("decide", "transition")
    entry["state"] = outcome
    return {
        "state": "decided",
        "stage": "decide",
        "stages": list(STAGES[:4]),
        "outcome": outcome,
        "entry": entry,
        "auth_req_id": identifier,
        "idempotent": False,
    }


def issue(decided, now):
    """Issue one bearer token for an approved, unexpired request."""
    if decided.get("state") != "decided":
        return decided
    entry = decided["entry"]
    stamp = _int(now, 0, 10 ** 9)
    if entry["state"] != "approved":
        return _skip("issue", "pending")
    if entry["used"]:
        return _skip("issue", "consumed")
    if stamp > entry["expires_at"]:
        return _skip("issue", "expired")
    entry["used"] = True
    digest = hashlib.sha256(
        "{}:{}:{}".format(decided["auth_req_id"], entry["client_id"], ",".join(entry["scope"])).encode("ascii")
    ).hexdigest()[:24]
    return {
        "state": "issued",
        "stage": "issue",
        "stages": list(STAGES),
        "access_token": "at_" + digest,
        "token_type": "Bearer",
        "expires_in": entry["expires_at"] - stamp,
        "scope": list(entry["scope"]),
        "auth_req_id": decided["auth_req_id"],
    }


def run_ciba(document, request, ledger, outcome, now):
    """Drive parse, begin, poll, decide and issue in order."""
    try:
        parsed = compile_client(document)
        stamp = _int(now, 0, 10 ** 9)
    except (ValueError, TypeError):
        return _rejected("parse", "malformed_client")
    try:
        begun = begin(parsed, request, ledger, stamp)
    except (ValueError, TypeError, KeyError):
        return _rejected("begin", "malformed_request")
    if begun["state"] != "begun":
        return begun
    identifier = begun["auth_req_id"]
    try:
        polled = poll_token(begun, ledger, identifier, parsed["client_id"], stamp)
    except (ValueError, TypeError, KeyError):
        return _rejected("poll", "malformed_poll")
    if polled["state"] != "polled":
        return polled
    try:
        decided = apply_callback(parsed, ledger, identifier, outcome, stamp)
    except (ValueError, TypeError, KeyError):
        return _rejected("decide", "malformed_callback")
    if decided["state"] != "decided":
        return decided
    decided = dict(decided)
    decided["auth_req_id"] = identifier
    try:
        return issue(decided, stamp)
    except (ValueError, TypeError, KeyError):
        return _rejected("issue", "malformed_issue")