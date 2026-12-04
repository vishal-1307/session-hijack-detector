"""Session snapshot and request-rate window shared across Vercel instances.

SQLite on /tmp belongs to one function instance and disappears on a cold
start. Vercel injects Runtime Cache (RUNTIME_CACHE_ENDPOINT) so every
instance in the region reads the same short-lived record. Locally the
same API falls back to process memory, which is enough for one Flask
process and the unit tests.
"""

from __future__ import annotations

import os
import secrets
import threading
import time

import risk_engine

_lock = threading.Lock()
_cache = None
_cache_ready = False

_SESSION_TTL = 8 * 60 * 60
_RATE_TTL = risk_engine.RATE_WINDOW_SECONDS + 10


def backend_name() -> str:
    if os.getenv("RUNTIME_CACHE_ENDPOINT") and os.getenv("RUNTIME_CACHE_HEADERS"):
        return "vercel"
    return "memory"


def _client():
    global _cache, _cache_ready
    if _cache_ready:
        return _cache
    with _lock:
        if _cache_ready:
            return _cache
        try:
            from vercel.cache import RuntimeCache

            _cache = RuntimeCache(namespace="aegis-ca")
        except Exception:
            _cache = None
        _cache_ready = True
        return _cache


def _session_key(jti: str) -> str:
    return "session-" + jti


def _rate_key(jti: str) -> str:
    return "rate-" + jti


def save_session(session: dict) -> None:
    cache = _client()
    if cache is None or not session.get("jti"):
        return
    payload = {
        "jti": session.get("jti"),
        "username": session.get("username"),
        "role": session.get("role"),
        "display_name": session.get("display_name"),
        "baseline_ip": session.get("baseline_ip") or "",
        "baseline_ua": session.get("baseline_ua") or "",
        "baseline_fp": session.get("baseline_fp") or "",
        "baseline_device": session.get("baseline_device") or "",
        "grace_until": session.get("grace_until"),
        "created_at": session.get("created_at"),
        "last_seen": session.get("last_seen"),
        "revoked": int(session.get("revoked") or 0),
        "revoke_reason": session.get("revoke_reason"),
        "pending_step_up": int(session.get("pending_step_up") or 0),
        "otp_code": session.get("otp_code"),
        "otp_expires": session.get("otp_expires"),
        "otp_attempts": int(session.get("otp_attempts") or 0),
        "request_count": int(session.get("request_count") or 0),
        "burst_run": int(session.get("burst_run") or 0),
        "last_score": session.get("last_score"),
        "last_base": session.get("last_base"),
        "last_decision": session.get("last_decision"),
        "last_reasons": session.get("last_reasons"),
        "hijack_count": int(session.get("hijack_count") or 0),
        "hijack_verified": int(session.get("hijack_verified") or 0),
        "owner_alert": session.get("owner_alert"),
    }
    try:
        cache.set(_session_key(session["jti"]), payload, {"ttl": _SESSION_TTL, "name": "aegis-session"})
    except Exception:
        return


def load_session(jti: str) -> dict | None:
    cache = _client()
    if cache is None or not jti:
        return None
    try:
        snap = cache.get(_session_key(jti))
    except Exception:
        return None
    if not isinstance(snap, dict) or snap.get("jti") != jti:
        return None
    return dict(snap)


def observe_rate(jti: str, now_ts: float | None = None) -> int:
    """Record this request and return how many fall inside the rate window.

    Retries the read-merge-write so two instances do not erase each other's
    timestamps. Returns 0 when the cache cannot be used; the caller then
    trusts the local SQLite count.
    """
    cache = _client()
    if cache is None or not jti:
        return 0
    now_ts = time.time() if now_ts is None else now_ts
    window = risk_engine.RATE_WINDOW_SECONDS
    my_id = secrets.token_hex(8)
    key = _rate_key(jti)
    best = 1
    try:
        for _ in range(6):
            raw = cache.get(key)
            events = []
            if isinstance(raw, dict):
                events = [dict(item) for item in raw.get("events") or [] if isinstance(item, dict)]
            events = [item for item in events if now_ts - float(item.get("t") or 0) <= window]
            if not any(item.get("id") == my_id for item in events):
                events.append({"id": my_id, "t": now_ts})
            events = events[-40:]
            cache.set(key, {"events": events}, {"ttl": _RATE_TTL, "name": "aegis-rate"})
            seen = cache.get(key)
            live = []
            if isinstance(seen, dict):
                live = [
                    item
                    for item in seen.get("events") or []
                    if isinstance(item, dict) and now_ts - float(item.get("t") or 0) <= window
                ]
            best = max(best, len(events), len(live))
            if any(item.get("id") == my_id for item in live) and len(live) >= len(events):
                return len(live)
        return best
    except Exception:
        return 0
