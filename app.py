"""Context-aware adaptive authentication and session-hijack detector.

Vercel loads the Flask instance named ``app`` from this file.
Local viva: ``python app.py`` (listens on 0.0.0.0:$PORT, default 5000).
"""

from __future__ import annotations

import json
import logging
import os
import re
import secrets
import threading
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

import jwt
from flask import (
    Flask,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    send_from_directory,
)
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash

import config
import database
import risk_engine
import shared_state

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("aegis")

app = Flask(
    __name__,
    template_folder=os.path.join(config.ROOT, "templates"),
    static_folder=os.path.join(config.ROOT, "public", "static"),
    static_url_path="/static",
)
app.config["SECRET_KEY"] = config.JWT_SECRET
app.config["JSON_SORT_KEYS"] = False

PUBLIC_PATHS = {
    "/",
    "/login",
    "/signup",
    "/api/login",
    "/api/signup",
    "/api/health",
    "/api/model",
    "/favicon.svg",
    "/favicon.ico",
}
UNSCORED_PATHS = {"/step-up", "/api/step-up/verify", "/api/logout", "/api/demo/hijack"}
GRACE_SECONDS = 30
IST = ZoneInfo("Asia/Kolkata")
_ready = False
_ready_lock = threading.Lock()
_score_lock = threading.Lock()
_login_failures: dict[str, list[datetime]] = {}
_DUMMY_HASH = generate_password_hash("not-a-real-password")


def ensure_ready() -> None:
    global _ready
    if _ready:
        return
    with _ready_lock:
        if _ready:
            return
        database.init_db()
        database.seed_users(generate_password_hash)
        risk_engine.load()
        where = "postgres" if database.using_postgres() else database.sqlite_file()
        log.info("Ready. database=%s users=%s", where, database.user_count())
        _ready = True


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def normalize_ua(value: str | None) -> str:
    return (value or "").strip()[:512]


def normalize_fp(value: str | None) -> str:
    return (value or "").strip().lower()[:128]


def client_ip() -> str:
    """Client address for the risk baseline.

    ``X-Simulated-IP`` is how the attack simulator imitates a network change.
    Hosted platforms such as Vercel replace ``X-Forwarded-For`` with the TCP
    client, so a script cannot move that value. Set ``ALLOW_SIMULATED_IP=0``
    to ignore the demo header and keep only the platform address.
    """
    if os.environ.get("ALLOW_SIMULATED_IP", "1").strip().lower() not in {"0", "false", "no", "off"}:
        simulated = (request.headers.get("X-Simulated-IP") or "").split(",")[0].strip()
        if simulated:
            return simulated[:64]
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        hop = forwarded.split(",")[0].strip()
        if hop:
            return hop[:64]
    real = request.headers.get("X-Real-IP", "").strip()
    if real:
        return real[:64]
    return (request.remote_addr or "0.0.0.0")[:64]


def request_payload() -> dict:
    """JSON from fetch, including a body sent without the JSON content type."""
    if request.is_json:
        data = request.get_json(silent=True)
        if isinstance(data, dict):
            return data
    raw = request.get_data(cache=True, as_text=True) or ""
    stripped = raw.lstrip()
    if stripped.startswith("{"):
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError:
            data = None
        if isinstance(data, dict):
            return data
    if request.form:
        return request.form
    return {}


def request_fingerprint() -> str:
    header = normalize_fp(request.headers.get("X-Device-Fingerprint"))
    if header:
        return header
    body_fp = normalize_fp(request_payload().get("fingerprint"))
    if body_fp:
        return body_fp
    return normalize_fp(request.cookies.get("device_fp"))


def wants_json() -> bool:
    if request.headers.get("X-Requested-With", "").lower() == "fetch":
        return True
    accept = request.headers.get("Accept", "")
    if "application/json" in accept and "text/html" not in accept:
        return True
    if request.path.startswith("/api/") and "text/html" not in accept:
        return True
    return False


def read_token() -> str:
    auth = request.headers.get("Authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return request.cookies.get("access_token", "")


def resolve_auth() -> dict | None:
    token = read_token()
    if not token:
        return None
    try:
        payload = jwt.decode(token, config.JWT_SECRET, algorithms=["HS256"])
    except jwt.PyJWTError:
        return None
    jti = payload.get("jti", "")
    session = database.get_session_by_jti(jti)
    snap = shared_state.load_session(jti)
    if session is None and snap:
        session = database.ensure_session_from_snapshot(snap)
    elif session is not None and snap and int(snap.get("revoked") or 0) and not int(session.get("revoked") or 0):
        session = database.ensure_session_from_snapshot(snap)
    if not session or session["username"] != payload.get("sub"):
        return None
    return {"session": session, "payload": payload}


def publish_session(session_id: int | None) -> None:
    if not session_id:
        return
    fresh = database.get_session_by_id(session_id)
    if fresh:
        shared_state.save_session(fresh)


def issue_token(session: dict) -> str:
    issued = now_utc()
    payload = {
        "sub": session["username"],
        "uid": session["user_id"],
        "role": session["role"],
        "jti": session["jti"],
        "iss": "aegis-ca",
        "iat": int(issued.timestamp()),
        "exp": int((issued + timedelta(hours=config.JWT_HOURS)).timestamp()),
    }
    token = jwt.encode(payload, config.JWT_SECRET, algorithm="HS256")
    if isinstance(token, bytes):
        return token.decode()
    return token


def cookie_secure() -> bool:
    return bool(request.is_secure or config.on_vercel())


def set_auth_cookies(response, token: str, fingerprint: str):
    response.set_cookie(
        "access_token",
        token,
        httponly=True,
        samesite="Lax",
        secure=cookie_secure(),
        max_age=config.JWT_HOURS * 3600,
        path="/",
    )
    if fingerprint:
        response.set_cookie(
            "device_fp",
            fingerprint,
            httponly=False,
            samesite="Lax",
            secure=cookie_secure(),
            max_age=30 * 24 * 3600,
            path="/",
        )
    device_secret = getattr(g, "device_secret", None)
    if device_secret:
        response.set_cookie(
            "device_secret",
            device_secret,
            httponly=True,
            samesite="Lax",
            secure=cookie_secure(),
            max_age=config.JWT_HOURS * 3600,
            path="/",
        )
    return response


def clear_auth_cookie(response):
    response.delete_cookie("access_token", path="/")
    return response


def _match_bit(current: str | None, baseline: str | None) -> int:
    return 1 if (current or "") == (baseline or "") else 0


def _fp_bit(current: str | None, baseline: str | None) -> int | None:
    if not current:
        return None
    return 1 if current == (baseline or "") else 0


def _drift_flag(match) -> int | None:
    if match is None:
        return None
    return 0 if int(match) == 1 else 1


def _short_agent(ua: str) -> str:
    text = ua or "unknown browser"
    return text if len(text) <= 42 else text[:39] + "…"


def risk_label(score) -> str:
    if score is None:
        return "Dangerous"
    value = int(score)
    if value >= risk_engine.REVOKE_AT:
        return "Dangerous"
    if value >= risk_engine.ALLOW_BELOW:
        return "Suspicious"
    return "Safe"


def format_ist(value: str | None) -> str:
    if not value:
        return "—"
    try:
        parsed = _parse_iso(value)
    except (TypeError, ValueError):
        return str(value)
    return parsed.astimezone(IST).strftime("%H:%M:%S") + " IST"


def _in_grace(session: dict) -> bool:
    raw = session.get("grace_until")
    if not raw:
        return False
    try:
        return _parse_iso(raw) >= now_utc()
    except (TypeError, ValueError):
        return False


def _is_poll() -> bool:
    return request.headers.get("X-Aegis-Poll", "") == "1"


def device_cookie_is_foreign(session: dict) -> bool:
    """A browser replay of access_token without this login's device cookie.

    API clients authenticate with Authorization and are not judged by the
    cookie. A browser that only copied access_token has no bearer header
    and no matching device_secret, so it is another device.
    """
    baseline = session.get("baseline_device") or ""
    if not baseline:
        return False
    if request.headers.get("Authorization", "").lower().startswith("bearer "):
        return False
    presented = request.cookies.get("device_secret") or ""
    if not request.cookies.get("access_token"):
        return False
    return presented != baseline


def request_is_foreign(session: dict) -> bool:
    ip_match = client_ip() == (session.get("baseline_ip") or "")
    fp = request_fingerprint()
    baseline_fp = session.get("baseline_fp") or ""
    fp_mismatch = bool(fp) and fp != baseline_fp
    return (not ip_match) or fp_mismatch or device_cookie_is_foreign(session)


def owner_alert_view(session: dict) -> dict | None:
    raw = session.get("owner_alert")
    if not raw:
        return None
    try:
        data = json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    data["demo_otp"] = session.get("otp_code") or ""
    return data


def aligned_decision(score, stored: str | None = None) -> str:
    """A stored label never outranks the score band."""
    if score is None:
        return stored or "REVOKE"
    return risk_engine.decision_for(int(score))


def present_event(row: dict) -> dict:
    score = row.get("risk_score")
    gap = row.get("gap_ms")
    return {
        "id": row.get("id"),
        "created_at": row.get("created_at"),
        "time_ist": format_ist(row.get("created_at")),
        "username": row.get("username") or "",
        "endpoint": row.get("endpoint") or "—",
        "ip": row.get("ip") or "—",
        "user_agent": row.get("user_agent") or "",
        "ip_drift": _drift_flag(row.get("ip_match")),
        "ua_drift": _drift_flag(row.get("ua_match")),
        "fp_drift": _drift_flag(row.get("fp_match")),
        "interval_s": None if gap is None else round(int(gap) / 1000, 3),
        "gap_ms": gap,
        "risk_score": score,
        "decision": aligned_decision(score, row.get("decision")),
        "label": risk_label(score if score is not None else None),
        "event": row.get("event") or "",
        "reasons": row.get("reasons") or "",
        "fingerprint_match": (
            "missing" if row.get("fp_match") is None else "match" if int(row.get("fp_match")) == 1 else "mismatch"
        ),
    }


def present_session(row: dict, current_id: int | None) -> dict:
    revoked = bool(int(row.get("revoked") or 0))
    score = row.get("last_score")
    if revoked:
        status = "REVOKE"
    else:
        status = aligned_decision(score, "ALLOW")
    token = row.get("jti") or str(row["id"])
    fingerprint = row.get("baseline_fp") or ""
    return {
        "id": row["id"],
        "session_uid": token[:8],
        "username": row["username"],
        "role": row["role"],
        "display_name": row["display_name"],
        "ip": row["baseline_ip"],
        "user_agent": row["baseline_ua"],
        "fingerprint": fingerprint[:12],
        "created_at": row["created_at"],
        "last_seen": row["last_seen"],
        "revoked": revoked,
        "pending_step_up": bool(row["pending_step_up"]),
        "request_count": row["request_count"],
        "last_score": score,
        "last_decision": status,
        "status": status,
        "active": not revoked,
        "alert": "otp_pending" if row.get("owner_alert") else ("otp_verified" if int(row.get("hijack_verified") or 0) else ""),
        "current": row["id"] == current_id,
    }


def home_for(role: str) -> str:
    return "/admin" if role == "admin" else "/dashboard"


def safe_next(value: str | None, role: str) -> str:
    target = (value or "").strip()
    if not target.startswith("/") or target.startswith("//") or target.startswith("/api/"):
        return home_for(role)
    if target.startswith("/admin") and role != "admin":
        return home_for(role)
    return target


def json_error(status: int, **body):
    payload = {"ok": False, **body}
    return jsonify(payload), status


def _unauthenticated():
    if wants_json() or request.path.startswith("/api/"):
        return json_error(401, error="auth_required", message="Sign in required")
    nxt = request.path if request.path.startswith("/") else "/dashboard"
    return redirect(f"/login?next={nxt}")


def _forbidden_role():
    if wants_json() or request.path.startswith("/api/"):
        return json_error(403, error="forbidden", message="Admin role required")
    return render_template("forbidden.html"), 403


def _blocked_response(result: risk_engine.ScoreResult):
    body = {
        "ok": False,
        "error": "device_blocked",
        "message": "This device was blocked. The session owner has to confirm it.",
        "label": risk_label(result.score),
        **result.as_dict(),
    }
    body.pop("demo_otp", None)
    if wants_json() or request.path.startswith("/api/"):
        return jsonify(body), 403
    return (
        render_template(
            "blocked.html",
            result=result,
            label=risk_label(result.score),
            reason_text=risk_engine.REASON_TEXT,
        ),
        403,
    )


def _revoked_response(result: risk_engine.ScoreResult | None = None, *, already: bool = False):
    body = {
        "ok": False,
        "decision": "REVOKE" if result is None else result.decision,
        "message": "This session was revoked. Sign in again.",
        "label": risk_label(None if result is None else result.score),
    }
    if already:
        body["error"] = "session_revoked"
    if result is not None:
        body.update(result.as_dict())
    if wants_json() or request.path.startswith("/api/"):
        return jsonify(body), 403
    return (
        render_template(
            "revoked.html",
            result=result,
            already=already,
            reason_text=risk_engine.REASON_TEXT,
        ),
        403,
    )


def _stepup_response(result: risk_engine.ScoreResult, otp: str):
    if config.DEMO_EXPOSE_OTP:
        log.warning("DEMO OTP for %s (session %s): %s", g.session["username"], g.session["id"], otp)
    body = {
        "ok": False,
        "message": "Step-up verification required",
        **result.as_dict(),
    }
    if config.DEMO_EXPOSE_OTP:
        body["demo_otp"] = otp
    if wants_json() or request.path.startswith("/api/"):
        return jsonify(body), 401
    return redirect("/step-up")


def _login_blocked(ip: str) -> bool:
    window = now_utc() - timedelta(minutes=5)
    attempts = [stamp for stamp in _login_failures.get(ip, []) if stamp >= window]
    _login_failures[ip] = attempts
    return len(attempts) >= 8


def _note_login_failure(ip: str) -> None:
    _login_failures.setdefault(ip, []).append(now_utc())


def _clear_login_failures(ip: str) -> None:
    _login_failures.pop(ip, None)


def _parse_iso(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def assess_session(session: dict) -> risk_engine.ScoreResult:
    ip = client_ip()
    ua = normalize_ua(request.headers.get("User-Agent"))
    fp = request_fingerprint()
    is_first = int(session["request_count"] or 0) == 0
    gap = None
    burst_run = 0
    if not is_first and session.get("last_seen"):
        gap = max(0.0, (now_utc() - _parse_iso(session["last_seen"])).total_seconds())
        if gap < risk_engine.FAST_GAP_SECONDS:
            burst_run = int(session.get("burst_run") or 0) + 1
        else:
            burst_run = 0

    baseline_fp = session.get("baseline_fp") or ""
    lazy_bind = False
    if fp and not baseline_fp:
        fp_match: bool | None = True
        lazy_bind = True
        baseline_fp = fp
    elif not fp:
        fp_match = None
    else:
        fp_match = fp == baseline_fp

    foreign = (ip != (session.get("baseline_ip") or "")) or (fp_match is False) or device_cookie_is_foreign(session)
    # The dashboard and admin console poll themselves. Those requests, and a
    # short grace after OTP, must not look like a scrape. A different device
    # is never quiet.
    quiet = (not foreign) and (_is_poll() or _in_grace(session))
    if quiet:
        gap = 2.0
        burst_run = 0
        recent = 1
    else:
        since = (now_utc() - timedelta(seconds=risk_engine.RATE_WINDOW_SECONDS)).isoformat()
        local_recent = database.recent_telemetry_count(session["id"], since) + (0 if is_first else 1)
        shared_recent = 0 if is_first else shared_state.observe_rate(session["jti"])
        recent = max(local_recent, shared_recent, 1)
    result = risk_engine.score_request(
        ip_match=ip == (session.get("baseline_ip") or ""),
        ua_match=ua == (session.get("baseline_ua") or ""),
        fp_match=fp_match,
        gap_seconds=gap,
        burst_run=burst_run,
        recent_count=recent,
        is_first=is_first,
    )
    if device_cookie_is_foreign(session) and fp_match is not False and "device_changed" not in result.reasons:
        result.reasons.append("device_changed")
        result.penalty_items.append({"code": "device_changed", "points": risk_engine.PENALTY_FP})
        result.penalties += risk_engine.PENALTY_FP
        result.score = int(min(100, result.score + risk_engine.PENALTY_FP))
        result.decision = risk_engine.decision_for(result.score)

    decision = result.decision
    prior_hijacks = int(session.get("hijack_count") or 0)
    verified = int(session.get("hijack_verified") or 0)
    attacker_block = False
    force_revoke = False
    if foreign and (prior_hijacks >= 1 or verified):
        force_revoke = True
    elif (not foreign) and decision == "REVOKE":
        force_revoke = True
    elif foreign:
        attacker_block = True

    revoked = 1 if force_revoke else 0
    pending = 0 if attacker_block or force_revoke else (1 if decision == "STEP_UP" else 0)
    otp_code = session.get("otp_code")
    otp_expires = session.get("otp_expires")
    otp_attempts = int(session.get("otp_attempts") or 0)
    event = "request"
    reasons = list(result.reasons)
    if attacker_block:
        otp_code = f"{secrets.randbelow(900000) + 100000}"
        otp_expires = (now_utc() + timedelta(minutes=5)).isoformat()
        otp_attempts = 0
        event = "blocked_attacker"
        if "blocked_attacker" not in reasons:
            reasons.append("blocked_attacker")
    elif force_revoke:
        otp_code = None
        otp_expires = None
        otp_attempts = 0
        event = "forced_relogin"
        if "forced_relogin" not in reasons:
            reasons.append("forced_relogin")
    elif decision == "STEP_UP":
        otp_code = f"{secrets.randbelow(900000) + 100000}"
        otp_expires = (now_utc() + timedelta(minutes=5)).isoformat()
        otp_attempts = 0
    elif quiet:
        event = "poll" if _is_poll() else "grace"
    elif decision == "ALLOW" and not session.get("owner_alert"):
        otp_code = None
        otp_expires = None
        otp_attempts = 0

    seen_at = now_utc().isoformat()
    kept_score = session.get("last_score")
    kept_decision = session.get("last_decision")
    database.apply_score(
        session_id=session["id"],
        seen_at=seen_at,
        ip=ip,
        ua=ua,
        fp=fp,
        fp_match=None if result.fp_match is None else int(bool(result.fp_match)),
        ip_match=int(bool(result.ip_match)),
        ua_match=int(bool(result.ua_match)),
        endpoint=request.path,
        gap_ms=result.gap_ms,
        risk_score=result.score,
        base_score=round(result.base, 2),
        decision=decision,
        reasons=",".join(reasons),
        burst_run=result.burst_run,
        request_count=int(session["request_count"] or 0) + 1,
        revoked=revoked,
        revoke_reason=",".join(result.reasons) if decision == "REVOKE" else session.get("revoke_reason"),
        pending_step_up=pending,
        otp_code=otp_code,
        otp_expires=otp_expires,
        otp_attempts=otp_attempts,
        baseline_fp=baseline_fp if lazy_bind or baseline_fp else (session.get("baseline_fp") or ""),
        event=event,
    )
    if attacker_block:
        alert = {
            "ip": ip,
            "user_agent": ua,
            "fingerprint": (fp or "")[:12],
            "at": seen_at,
            "score": result.score,
            "label": risk_label(result.score),
            "reasons": reasons,
            "message": (
                f"Someone tried to use your session from another device "
                f"({ip}, {_short_agent(ua)}, {format_ist(seen_at)})."
            ),
        }
        database.set_hijack_state(
            session["id"],
            hijack_count=prior_hijacks + 1,
            hijack_verified=verified,
            owner_alert=json.dumps(alert),
            last_score=kept_score if kept_score is not None else 0,
            last_decision=kept_decision or "ALLOW",
        )
    if lazy_bind:
        session["baseline_fp"] = baseline_fp
    result.reasons = reasons
    publish_session(session["id"])
    g.seen_fp = fp
    g.attacker_block = attacker_block
    g.force_revoke = force_revoke
    g.fresh_otp = otp_code if decision == "STEP_UP" and not attacker_block and not force_revoke else None
    return result


@app.before_request
def gate():
    ensure_ready()
    if request.path.startswith("/static") or request.method == "OPTIONS":
        return None
    # Unmatched paths should 404 instead of bouncing to the login page.
    if request.endpoint is None:
        return None
    if request.path in PUBLIC_PATHS:
        return None

    auth = resolve_auth()
    if auth is None:
        return _unauthenticated()
    g.user = auth["session"]
    g.session = auth["session"]

    if request.path.startswith("/admin") or request.path.startswith("/api/admin"):
        if g.user["role"] != "admin":
            return _forbidden_role()

    if request.path in UNSCORED_PATHS and not (
        request.path in {"/step-up", "/api/step-up/verify"} and request_is_foreign(g.session)
    ):
        return None

    if int(g.session.get("revoked") or 0) == 1:
        database.log_revoked_attempt(
            g.session,
            ip=client_ip(),
            ua=normalize_ua(request.headers.get("User-Agent")),
            fp=request_fingerprint(),
            endpoint=request.path,
            ip_match=_match_bit(client_ip(), g.session.get("baseline_ip")),
            ua_match=_match_bit(normalize_ua(request.headers.get("User-Agent")), g.session.get("baseline_ua")),
            fp_match=_fp_bit(request_fingerprint(), g.session.get("baseline_fp")),
        )
        return _revoked_response(already=True)

    with _score_lock:
        # Reload so two overlapping requests see the latest burst counter.
        current = database.get_session_by_id(g.session["id"])
        if current is None:
            return _unauthenticated()
        g.session = current
        g.user = current
        if int(current.get("revoked") or 0) == 1:
            return _revoked_response(already=True)
        result = assess_session(current)
    g.risk = result
    if getattr(g, "force_revoke", False):
        return _revoked_response(result)
    if getattr(g, "attacker_block", False):
        return _blocked_response(result)
    if result.decision == "REVOKE":
        return _revoked_response(result)
    if result.decision == "STEP_UP":
        return _stepup_response(result, g.fresh_otp or "")
    return None


@app.after_request
def security_headers(response):
    if request.path.startswith("/static"):
        response.headers["Cache-Control"] = "no-cache"
    else:
        response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["X-Frame-Options"] = "DENY"
    fp = getattr(g, "seen_fp", None)
    if fp and "device_fp" not in response.headers.get("Set-Cookie", ""):
        # Echo the fingerprint the gate already trusted so later navigations send it.
        existing = response.headers.getlist("Set-Cookie")
        if not any(item.startswith("device_fp=") for item in existing):
            response.set_cookie(
                "device_fp",
                fp,
                httponly=False,
                samesite="Lax",
                secure=cookie_secure(),
                max_age=30 * 24 * 3600,
                path="/",
            )
    return response


@app.context_processor
def inject_globals():
    user = getattr(g, "user", None)
    return {
        "current_user": user,
        "demo_otp_exposed": config.DEMO_EXPOSE_OTP,
        "reason_text": risk_engine.REASON_TEXT,
        "policy": risk_engine.public_info(),
        "risk_label": risk_label,
        "format_ist": format_ist,
    }


@app.get("/favicon.svg")
def favicon():
    return send_from_directory(os.path.join(config.ROOT, "public"), "favicon.svg")


@app.get("/favicon.ico")
def favicon_ico():
    return redirect("/favicon.svg")


@app.get("/")
def landing_page():
    return render_template("landing.html")


@app.get("/login")
def login_page():
    auth = resolve_auth()
    if auth and not int(auth["session"].get("revoked") or 0):
        return redirect(home_for(auth["session"]["role"]))
    notice = ""
    if request.args.get("revoked"):
        notice = "This session was revoked. Sign in again."
    return render_template(
        "login.html",
        accounts=config.DEMO_ACCOUNTS,
        next_path=request.args.get("next", ""),
        error=notice,
    )


def _password_issues(password: str) -> list[str]:
    issues = []
    if len(password) < 8:
        issues.append("At least 8 characters")
    if not re.search(r"[A-Za-z]", password):
        issues.append("One letter")
    if not re.search(r"\d", password):
        issues.append("One number")
    return issues


def _clean_email(value: str) -> tuple[str | None, str | None]:
    email = value.strip().lower()
    if not email:
        return None, None
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        return None, "Enter a valid email or leave it blank"
    return email, None


def _signup_fields(payload) -> tuple[dict | None, dict]:
    username = str(payload.get("username") or "").strip().lower()
    email, email_error = _clean_email(str(payload.get("email") or ""))
    password = str(payload.get("password") or "")
    confirm = str(payload.get("confirm") or payload.get("password_confirm") or "")
    errors = {}
    if not re.fullmatch(r"[a-z0-9_]{3,32}", username):
        errors["username"] = "3–32 letters, numbers, or underscores"
    elif database.get_user(username):
        errors["username"] = "That username is taken"
    if email_error:
        errors["email"] = email_error
    issues = _password_issues(password)
    if issues:
        errors["password"] = ". ".join(issues)
    if password != confirm:
        errors["confirm"] = "Passwords do not match"
    if errors:
        return None, errors
    return {"username": username, "email": email, "password": password}, errors


def _open_session(user: dict, payload):
    fp = normalize_fp(payload.get("fingerprint")) or request_fingerprint()
    ua = normalize_ua(request.headers.get("User-Agent"))
    session = database.create_session(
        user=user,
        jti=secrets.token_urlsafe(24),
        ip=client_ip(),
        ua=ua,
        fp=fp,
    )
    device_secret = secrets.token_urlsafe(24)
    database.execute(
        "UPDATE sessions SET baseline_device = ? WHERE id = ?",
        (device_secret, session["id"]),
    )
    session = database.get_session_by_id(session["id"]) or session
    g.device_secret = device_secret
    shared_state.save_session(session)
    token = issue_token(session)
    destination = safe_next(payload.get("next"), session["role"])
    body = {
        "ok": True,
        "token": token,
        "redirect": destination,
        "user": {
            "username": session["username"],
            "role": session["role"],
            "display_name": session["display_name"],
        },
    }
    if wants_json():
        response = jsonify(body)
    else:
        response = redirect(destination)
    return set_auth_cookies(response, token, fp)


@app.post("/api/login")
def login():
    payload = request_payload()
    username = str(payload.get("username") or "").strip().lower()
    password = str(payload.get("password") or "")
    ip = client_ip()
    if _login_blocked(ip):
        if wants_json():
            return json_error(429, error="rate_limited", message="Too many sign-in attempts. Wait a few minutes.")
        return render_template(
            "login.html",
            accounts=config.DEMO_ACCOUNTS,
            error="Too many sign-in attempts. Wait a few minutes.",
            next_path="",
        ), 429

    user = database.get_user(username)
    password_ok = False
    if user is None:
        check_password_hash(_DUMMY_HASH, password)
    else:
        password_ok = check_password_hash(user["password_hash"], password)
    if not password_ok:
        _note_login_failure(ip)
        if wants_json():
            return json_error(401, error="invalid_credentials", message="Invalid username or password")
        return render_template(
            "login.html",
            accounts=config.DEMO_ACCOUNTS,
            error="Invalid username or password",
            next_path="",
        ), 401

    _clear_login_failures(ip)
    return _open_session(user, payload)


@app.get("/signup")
def signup_page():
    auth = resolve_auth()
    if auth and not int(auth["session"].get("revoked") or 0):
        return redirect(home_for(auth["session"]["role"]))
    return render_template("signup.html", errors={}, ephemeral=not database.using_postgres())


@app.post("/api/signup")
def signup():
    payload = request_payload()
    ip = client_ip()
    if _login_blocked(ip):
        message = "Too many attempts. Wait a few minutes."
        if wants_json():
            return json_error(429, error="rate_limited", message=message)
        return render_template("signup.html", errors={"form": message}, ephemeral=not database.using_postgres()), 429
    account, errors = _signup_fields(payload)
    shown = {
        "username": str(payload.get("username") or ""),
        "email": str(payload.get("email") or ""),
    }
    if account is None:
        if wants_json():
            return json_error(400, error="validation", message="Check the form", fields=errors)
        return render_template(
            "signup.html",
            errors=errors,
            ephemeral=not database.using_postgres(),
            form=shown,
        ), 400
    try:
        user = database.create_user(
            username=account["username"],
            password_hash=generate_password_hash(account["password"]),
            email=account["email"],
            display_name=account["username"],
        )
    except Exception as exc:
        if "unique" not in str(exc).lower():
            raise
        errors = {"username": "That username is taken"}
        if wants_json():
            return json_error(400, error="validation", message="Check the form", fields=errors)
        return render_template(
            "signup.html",
            errors=errors,
            ephemeral=not database.using_postgres(),
            form=shown,
        ), 400
    return _open_session(user, payload)


@app.post("/api/logout")
def logout():
    session = getattr(g, "session", None)
    if session and not int(session.get("revoked") or 0):
        database.revoke_session(session["id"], "logout")
        publish_session(session["id"])
    if wants_json():
        response = jsonify({"ok": True})
    else:
        response = redirect("/")
    return clear_auth_cookie(response)


@app.get("/api/health")
def health():
    ensure_ready()
    payload = {
        "ok": True,
        "service": "aegis-session-hijack-detector",
        "database": "postgres" if database.using_postgres() else "sqlite",
        "users": database.user_count(),
        "model": True,
        "rate_cache": shared_state.backend_name(),
    }
    if not wants_json():
        return render_template(
            "endpoint.html",
            title="Health",
            fields=(
                ("Status", "ok" if payload["ok"] else "down"),
                ("Database", payload["database"]),
                ("Users", payload["users"]),
            ),
        )
    return jsonify(payload)


@app.get("/api/model")
def model_info():
    ensure_ready()
    payload = {"ok": True, **risk_engine.public_info()}
    if not wants_json():
        tiers = payload.get("tiers") or {}
        return render_template(
            "endpoint.html",
            title="Model",
            fields=tuple((name, band) for name, band in tiers.items()),
        )
    return jsonify(payload)


@app.get("/dashboard")
def dashboard():
    account = config.ACCOUNTS.get(g.user["username"], config.DEFAULT_ACCOUNT)
    history = [present_event(row) for row in database.session_telemetry(g.session["id"], limit=8)]
    session_row = database.get_session_by_id(g.session["id"]) or g.session
    return render_template(
        "dashboard.html",
        account=account,
        risk=g.risk,
        history=history,
        session_row=session_row,
        owner_alert=owner_alert_view(session_row),
        label=risk_label(g.risk.score),
    )


@app.get("/api/me")
def me():
    if not wants_json():
        return redirect("/dashboard")
    return jsonify(
        {
            "ok": True,
            "user": {
                "username": g.user["username"],
                "role": g.user["role"],
                "display_name": g.user["display_name"],
            },
            "session_id": g.session["id"],
            **g.risk.as_dict(),
        }
    )


@app.get("/api/dashboard")
def api_dashboard():
    if not wants_json():
        return redirect("/dashboard")
    account = config.ACCOUNTS.get(g.user["username"], config.DEFAULT_ACCOUNT)
    return jsonify(
        {
            "ok": True,
            "user": {
                "username": g.user["username"],
                "role": g.user["role"],
                "display_name": g.user["display_name"],
            },
            "account": {
                "holder": account["holder"],
                "number": account["account"],
                "balance": account["balance"],
                "branch": account["branch"],
            },
            "baseline": {
                "ip": g.session["baseline_ip"],
                "user_agent": g.session["baseline_ua"],
                "fingerprint": g.session["baseline_fp"],
            },
            "label": risk_label(g.risk.score),
            "owner_alert": owner_alert_view(database.get_session_by_id(g.session["id"]) or g.session),
            **g.risk.as_dict(),
        }
    )


def _verify_owner_alert(session: dict):
    if request_is_foreign(session):
        result = risk_engine.score_request(
            ip_match=False,
            ua_match=False,
            fp_match=False,
            gap_seconds=2.0,
            burst_run=0,
            recent_count=1,
            is_first=False,
        )
        return _blocked_response(result)
    if not _otp_current(session):
        session = _issue_otp(session)
        message = "That code expired. A new demo code is ready."
        if wants_json():
            body = {"ok": False, "error": "otp_expired", "message": message, "owner_alert": owner_alert_view(session)}
            if config.DEMO_EXPOSE_OTP:
                body["demo_otp"] = session.get("otp_code")
            return jsonify(body), 401
        return _stepup_context(session, error=message), 401
    payload = request_payload()
    code = str(payload.get("otp") or "").strip()
    if not secrets.compare_digest(code, str(session["otp_code"])):
        attempts = int(session.get("otp_attempts") or 0) + 1
        lockout = attempts >= 5
        database.mark_otp_failure(session["id"], attempts, revoke=lockout)
        publish_session(session["id"])
        if lockout:
            if wants_json():
                return json_error(403, decision="REVOKE", error="otp_failed", message="This session was revoked. Sign in again.")
            return render_template("revoked.html", result=None, already=True), 403
        remaining = 5 - attempts
        message = f"Incorrect code. {remaining} attempts left."
        if wants_json():
            return json_error(401, error="otp_incorrect", message=message)
        return _stepup_context(session, error=message), 401

    old_jti = session["jti"]
    new_jti = secrets.token_urlsafe(24)
    seen = now_utc().isoformat()
    database.confirm_owner(
        session["id"],
        new_jti,
        seen,
        ip=client_ip(),
        ua=normalize_ua(request.headers.get("User-Agent")),
        fp=request_fingerprint() or session.get("baseline_fp") or "",
        grace_until=(now_utc() + timedelta(seconds=GRACE_SECONDS)).isoformat(),
    )
    fresh = database.get_session_by_id(session["id"]) or session
    retired = dict(fresh)
    retired["jti"] = old_jti
    retired["revoked"] = 1
    retired["revoke_reason"] = "token_rotated"
    retired["owner_alert"] = None
    shared_state.save_session(retired)
    publish_session(fresh["id"])
    token = issue_token(fresh)
    destination = home_for(fresh["role"])
    if wants_json():
        response = jsonify({
            "ok": True,
            "decision": "ALLOW",
            "token": token,
            "redirect": destination,
            "message": "It's you. This session continues on a new token.",
        })
    else:
        response = redirect(destination)
    return set_auth_cookies(response, token, request_fingerprint() or fresh.get("baseline_fp") or "")


def _otp_current(session: dict) -> bool:
    code = session.get("otp_code")
    expires = session.get("otp_expires")
    if not code or not expires:
        return False
    return _parse_iso(expires) >= now_utc()


def _issue_otp(session: dict) -> dict:
    code = f"{secrets.randbelow(900000) + 100000}"
    expires = (now_utc() + timedelta(minutes=5)).isoformat()
    database.set_otp(session["id"], code, expires)
    publish_session(session["id"])
    fresh = database.get_session_by_id(session["id"]) or session
    return fresh


def _stepup_context(session: dict, error: str | None = None):
    if not _otp_current(session):
        session = _issue_otp(session)
    reasons = [part for part in (session.get("last_reasons") or "").split(",") if part]
    return render_template(
        "stepup.html",
        otp=session.get("otp_code"),
        score=session.get("last_score"),
        reasons=reasons,
        expires=session.get("otp_expires"),
        error=error,
    )


@app.post("/api/demo/hijack")
def demo_hijack():
    """Replay this session from a made-up device. The caller stays the owner."""
    session = database.get_session_by_id(g.session["id"]) or g.session
    if int(session.get("revoked") or 0):
        return _revoked_response(already=True)
    fake_ip = "203.0.113.50"
    fake_ua = "HijackBrowser/1.0"
    fake_fp = "ab" * 32
    result = risk_engine.score_request(
        ip_match=False,
        ua_match=False,
        fp_match=False,
        gap_seconds=2.0,
        burst_run=0,
        recent_count=1,
        is_first=False,
    )
    prior = int(session.get("hijack_count") or 0)
    verified = int(session.get("hijack_verified") or 0)
    seen = now_utc().isoformat()
    reasons = list(result.reasons)
    if prior >= 1 or verified:
        if "forced_relogin" not in reasons:
            reasons.append("forced_relogin")
        result.reasons = reasons
        database.apply_score(
            session_id=session["id"],
            seen_at=seen,
            ip=fake_ip,
            ua=fake_ua,
            fp=fake_fp,
            fp_match=0,
            ip_match=0,
            ua_match=0,
            gap_ms=None,
            risk_score=result.score,
            base_score=round(result.base, 2),
            decision=result.decision,
            reasons=",".join(reasons),
            burst_run=0,
            request_count=int(session.get("request_count") or 0) + 1,
            revoked=1,
            revoke_reason="forced_relogin",
            pending_step_up=0,
            otp_code=None,
            otp_expires=None,
            otp_attempts=0,
            baseline_fp=session.get("baseline_fp") or "",
            endpoint="/api/demo/hijack",
            event="forced_relogin",
        )
        publish_session(session["id"])
        return _revoked_response(result)
    code = f"{secrets.randbelow(900000) + 100000}"
    expires = (now_utc() + timedelta(minutes=5)).isoformat()
    if "blocked_attacker" not in reasons:
        reasons.append("blocked_attacker")
    database.apply_score(
        session_id=session["id"],
        seen_at=seen,
        ip=fake_ip,
        ua=fake_ua,
        fp=fake_fp,
        fp_match=0,
        ip_match=0,
        ua_match=0,
        gap_ms=None,
        risk_score=result.score,
        base_score=round(result.base, 2),
        decision=result.decision,
        reasons=",".join(reasons),
        burst_run=0,
        request_count=int(session.get("request_count") or 0) + 1,
        revoked=0,
        revoke_reason=session.get("revoke_reason"),
        pending_step_up=0,
        otp_code=code,
        otp_expires=expires,
        otp_attempts=0,
        baseline_fp=session.get("baseline_fp") or "",
        endpoint="/api/demo/hijack",
        event="blocked_attacker",
    )
    alert = {
        "ip": fake_ip,
        "user_agent": fake_ua,
        "fingerprint": fake_fp[:12],
        "at": seen,
        "score": result.score,
        "label": risk_label(result.score),
        "reasons": reasons,
        "message": (
            f"Someone tried to use your session from another device "
            f"({fake_ip}, {_short_agent(fake_ua)}, {format_ist(seen)})."
        ),
    }
    database.set_hijack_state(
        session["id"],
        hijack_count=prior + 1,
        hijack_verified=0,
        owner_alert=json.dumps(alert),
        last_score=session.get("last_score") if session.get("last_score") is not None else 0,
        last_decision=session.get("last_decision") or "ALLOW",
    )
    publish_session(session["id"])
    fresh = database.get_session_by_id(session["id"]) or session
    return jsonify({
        "ok": True,
        "blocked": True,
        "score": result.score,
        "label": risk_label(result.score),
        "decision": result.decision,
        "owner_alert": owner_alert_view(fresh),
        "message": "That device was blocked. Confirm it is you with the demo code.",
    })


@app.get("/step-up")
def step_up_page():
    session = database.get_session_by_id(g.session["id"])
    if session is None or int(session.get("revoked") or 0):
        return _revoked_response(already=True)
    if not int(session.get("pending_step_up") or 0):
        return redirect(home_for(session["role"]))
    return _stepup_context(session)


@app.post("/api/step-up/verify")
def verify_step_up():
    session = database.get_session_by_id(g.session["id"])
    if session is None or int(session.get("revoked") or 0):
        return _revoked_response(already=True)
    if session.get("owner_alert"):
        return _verify_owner_alert(session)
    if not int(session.get("pending_step_up") or 0):
        return json_error(400, error="no_challenge", message="No step-up challenge is waiting")
    if not _otp_current(session):
        session = _issue_otp(session)
        message = "That code expired. A new demo code is ready."
        if wants_json():
            body = {"ok": False, "error": "otp_expired", "message": message}
            if config.DEMO_EXPOSE_OTP:
                body["demo_otp"] = session.get("otp_code")
            return jsonify(body), 401
        return _stepup_context(session, error=message), 401

    payload = request_payload()
    code = str(payload.get("otp") or "").strip()
    if not secrets.compare_digest(code, str(session["otp_code"])):
        attempts = int(session.get("otp_attempts") or 0) + 1
        lockout = attempts >= 5
        database.mark_otp_failure(session["id"], attempts, revoke=lockout)
        publish_session(session["id"])
        if lockout:
            if wants_json():
                return json_error(403, decision="REVOKE", error="otp_failed", message="Too many incorrect codes. Session revoked.")
            return render_template("revoked.html", result=None, already=True), 403
        remaining = 5 - attempts
        message = f"Incorrect code. {remaining} attempts left."
        if wants_json():
            return json_error(401, error="otp_incorrect", message=message)
        return _stepup_context(session, error=message), 401

    ip = client_ip()
    ua = normalize_ua(request.headers.get("User-Agent"))
    fp = request_fingerprint() or session.get("baseline_fp") or ""
    database.complete_step_up(session, ip=ip, ua=ua, fp=fp)
    publish_session(session["id"])
    destination = home_for(session["role"])
    if wants_json():
        return jsonify({"ok": True, "decision": "ALLOW", "redirect": destination, "message": "Context rebound to this device"})
    return redirect(destination)


@app.get("/admin")
@app.get("/admin/sessions")
def admin_page():
    return render_template("admin.html", view="sessions")


@app.get("/admin/telemetry")
def admin_telemetry_page():
    return render_template("admin.html", view="telemetry")


@app.get("/api/admin/overview")
def admin_overview():
    if not wants_json():
        return redirect("/admin")
    user_filter = (request.args.get("user") or "").strip().lower()
    decision_filter = (request.args.get("decision") or "").strip().upper()
    telemetry = []
    for row in database.list_telemetry(160):
        event = present_event(row)
        if user_filter and event["username"].lower() != user_filter:
            continue
        if decision_filter and event["decision"] != decision_filter:
            continue
        telemetry.append(event)
        if len(telemetry) >= 80:
            break
    sessions = []
    for row in database.list_sessions(60):
        item = present_session(row, g.session["id"])
        if user_filter and item["username"].lower() != user_filter:
            continue
        if decision_filter and item["status"] != decision_filter:
            continue
        sessions.append(item)
    return jsonify(
        {
            "ok": True,
            "stats": database.stats(),
            "sessions": sessions,
            "telemetry": telemetry,
            "bands": {
                "ALLOW": f"0-{risk_engine.ALLOW_BELOW - 1}",
                "STEP_UP": f"{risk_engine.ALLOW_BELOW}-{risk_engine.REVOKE_AT - 1}",
                "REVOKE": f"{risk_engine.REVOKE_AT}-100",
            },
            **g.risk.as_dict(),
        }
    )


@app.post("/api/admin/sessions/<int:session_id>/revoke")
def admin_revoke(session_id: int):
    target = database.get_session_by_id(session_id)
    if target is None:
        return json_error(404, error="not_found", message="Session not found")
    if int(target.get("revoked") or 0):
        return jsonify({"ok": True, "already": True})
    database.revoke_session(session_id, "admin_revoke")
    publish_session(session_id)
    log.info("Admin %s revoked session %s (%s)", g.user["username"], session_id, target["username"])
    return jsonify({"ok": True, "revoked": session_id})


@app.errorhandler(404)
def not_found(_exc):
    if wants_json():
        return json_error(404, error="not_found", message="Route not found")
    return render_template("not_found.html"), 404


@app.errorhandler(Exception)
def unhandled(exc):
    if isinstance(exc, HTTPException):
        return exc.get_response()
    log.exception("request failed")
    if wants_json():
        return json_error(500, error="server_error", message="Unexpected server error")
    return render_template("not_found.html", server_error=True), 500


ensure_ready()


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="0.0.0.0", port=port, debug=False, threaded=True)
