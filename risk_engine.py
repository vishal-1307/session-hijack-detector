"""Behavioral anomaly score plus explicit session-context penalties.

The Isolation Forest is trained once per process on synthetic *normal*
telemetry (seeded, so cold starts agree). It only sees timing features.
IP, User-Agent, and device fingerprint are scored with fixed penalties:
a forest trained entirely on "no mismatch" has no variance on those
flags, so it cannot learn them. The penalties are the context-binding
policy, and the forest is the behavioral prior. The forest contribution
is capped so timing alone cannot revoke a session.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import numpy as np
from sklearn.ensemble import IsolationForest

ALLOW_BELOW = 40
REVOKE_AT = 75

PENALTY_IP = 42
PENALTY_UA = 40
PENALTY_FP = 42
PENALTY_FP_MISSING = 4
PENALTY_SHORT = 8
PENALTY_BURST = 34
PENALTY_SUSTAINED = 70
PENALTY_ELEVATED_RATE = 42
PENALTY_REQUEST_RATE = 80

FAST_GAP_SECONDS = 0.30
BURST_RUN_STEP = 5
BURST_RUN_REVOKE = 12
# A human or the admin poll stays under this. A scrape does not, even when
# every round trip takes more than a second.
RATE_WINDOW_SECONDS = 15
RATE_STEP_AT = 6
RATE_REVOKE_AT = 8
BASE_CAP = 30.0
NEUTRAL_GAP = 2.0
BEHAVIORAL_REASON_AT = 22.0

TRAINING_ROWS = 900
RANDOM_SEED = 42

_model: IsolationForest | None = None
_p10 = 0.0
_p90 = 0.0


@dataclass
class ScoreResult:
    score: int
    base: float
    penalties: int
    decision: str
    reasons: list[str] = field(default_factory=list)
    penalty_items: list[dict] = field(default_factory=list)
    gap_ms: int | None = None
    ip_match: bool = True
    ua_match: bool = True
    fp_match: bool | None = True
    burst_run: int = 0
    recent_count: int = 1
    is_first: bool = False

    def as_dict(self) -> dict:
        return {
            "risk_score": self.score,
            "base_score": round(self.base, 2),
            "penalties": self.penalties,
            "decision": self.decision,
            "reasons": self.reasons,
            "breakdown": self.penalty_items,
            "signals": {
                "ip_match": self.ip_match,
                "ua_match": self.ua_match,
                "fp_match": self.fp_match,
                "gap_ms": self.gap_ms,
                "burst_run": self.burst_run,
                "recent_count": self.recent_count,
                "first_request": self.is_first,
            },
        }


def decision_for(score: int) -> str:
    if score >= REVOKE_AT:
        return "REVOKE"
    if score >= ALLOW_BELOW:
        return "STEP_UP"
    return "ALLOW"


def load() -> None:
    """Fit the forest. Safe to call more than once."""
    global _model, _p10, _p90
    if _model is not None:
        return

    rng = np.random.default_rng(RANDOM_SEED)
    # Active browsing (around a couple of seconds) plus reading pauses.
    # Sub-second scrapes sit outside both clouds, which is what we want.
    active = np.clip(rng.lognormal(mean=0.7, sigma=0.45, size=640), 0.75, 12.0)
    idle = rng.uniform(5.0, 40.0, size=TRAINING_ROWS - active.size)
    gaps = np.concatenate([active, idle])
    rng.shuffle(gaps)
    velocity = 1.0 / gaps
    recent = rng.integers(1, 6, size=gaps.size).astype(float)
    features = np.column_stack([gaps, velocity, recent])

    model = IsolationForest(
        n_estimators=160,
        contamination=0.015,
        random_state=RANDOM_SEED,
        max_samples=256,
        n_jobs=1,
    )
    model.fit(features)
    samples = model.score_samples(features)
    _model = model
    _p10 = float(np.percentile(samples, 10))
    _p90 = float(np.percentile(samples, 90))


def _base_risk(gap_seconds: float, recent_count: int) -> float:
    if _model is None:
        raise RuntimeError("risk model is not trained")
    gap = float(min(max(gap_seconds, 0.001), 45.0))
    recent = float(min(max(recent_count, 1), 20))
    sample = float(
        _model.score_samples(np.array([[gap, 1.0 / gap, recent]], dtype=float))[0]
    )
    span = max(_p90 - _p10, 1e-6)
    if sample >= _p90:
        base = 1.0
    elif sample >= _p10:
        base = 1.0 + ((_p90 - sample) / span) * 15.0
    else:
        base = 16.0 + ((_p10 - sample) / span) * 10.0
    return float(min(BASE_CAP, max(0.0, base)))


def score_request(
    *,
    ip_match: bool,
    ua_match: bool,
    fp_match: bool | None,
    gap_seconds: float | None,
    burst_run: int,
    recent_count: int,
    is_first: bool,
) -> ScoreResult:
    """Combine the forest prior with context penalties.

    ``is_first`` is the first scored request of a session. It uses a
    neutral gap so the moment right after login is not treated as a burst.
    ``fp_match`` is None when the client sent no fingerprint.
    ``burst_run`` is the number of consecutive sub-threshold gaps,
    including this request when it is fast.
    """
    load()
    model_gap = NEUTRAL_GAP if is_first or gap_seconds is None else gap_seconds
    base = _base_risk(model_gap, 1 if is_first else recent_count)

    items: list[dict] = []
    reasons: list[str] = []

    def add(code: str, points: int) -> None:
        items.append({"code": code, "points": points})
        reasons.append(code)

    if not ip_match:
        add("ip_changed", PENALTY_IP)
    if not ua_match:
        add("ua_changed", PENALTY_UA)
    if fp_match is None:
        add("fingerprint_missing", PENALTY_FP_MISSING)
    elif not fp_match:
        add("fingerprint_changed", PENALTY_FP)

    effective_burst = 0
    if not is_first and gap_seconds is not None and gap_seconds < FAST_GAP_SECONDS:
        effective_burst = max(burst_run, 1)
        add("short_interval", PENALTY_SHORT)
        if effective_burst >= BURST_RUN_REVOKE:
            add("sustained_burst", PENALTY_SUSTAINED)
        elif effective_burst >= BURST_RUN_STEP:
            add("burst_pattern", PENALTY_BURST)

    # Rate is counted by the caller over RATE_WINDOW_SECONDS, including this
    # request. Sub-second gaps are not required: ten requests in fifteen
    # seconds is a scrape whether or not the client is far away.
    if not is_first and recent_count >= RATE_REVOKE_AT:
        add("request_rate", PENALTY_REQUEST_RATE)
    elif not is_first and recent_count >= RATE_STEP_AT:
        add("elevated_rate", PENALTY_ELEVATED_RATE)

    if base >= BEHAVIORAL_REASON_AT:
        reasons.append("behavioral_anomaly")

    penalties = sum(item["points"] for item in items)
    total = int(round(min(100.0, base + penalties)))
    gap_ms = None if gap_seconds is None or is_first else int(round(gap_seconds * 1000))
    return ScoreResult(
        score=total,
        base=base,
        penalties=penalties,
        decision=decision_for(total),
        reasons=reasons,
        penalty_items=items,
        gap_ms=gap_ms,
        ip_match=ip_match,
        ua_match=ua_match,
        fp_match=fp_match,
        burst_run=effective_burst,
        recent_count=1 if is_first else recent_count,
        is_first=is_first,
    )


def public_info() -> dict:
    load()
    return {
        "algorithm": "isolation_forest+context_penalties",
        "training_rows": TRAINING_ROWS,
        "random_seed": RANDOM_SEED,
        "features": ["gap_seconds", "velocity", "recent_count"],
        "base_cap": BASE_CAP,
        "neutral_gap_seconds": NEUTRAL_GAP,
        "fast_gap_seconds": FAST_GAP_SECONDS,
        "rate_window_seconds": RATE_WINDOW_SECONDS,
        "rate_step_at": RATE_STEP_AT,
        "rate_revoke_at": RATE_REVOKE_AT,
        "tiers": {
            "ALLOW": f"0-{ALLOW_BELOW - 1}",
            "STEP_UP": f"{ALLOW_BELOW}-{REVOKE_AT - 1}",
            "REVOKE": f"{REVOKE_AT}-100",
        },
        "penalties": {
            "ip_changed": PENALTY_IP,
            "ua_changed": PENALTY_UA,
            "fingerprint_changed": PENALTY_FP,
            "fingerprint_missing": PENALTY_FP_MISSING,
            "short_interval": PENALTY_SHORT,
            "burst_pattern": PENALTY_BURST,
            "sustained_burst": PENALTY_SUSTAINED,
            "elevated_rate": PENALTY_ELEVATED_RATE,
            "request_rate": PENALTY_REQUEST_RATE,
        },
        "burst_run_step": BURST_RUN_STEP,
        "burst_run_revoke": BURST_RUN_REVOKE,
    }


REASON_TEXT = {
    "ip_changed": "IP address differs from the login baseline",
    "ua_changed": "User-Agent differs from the login baseline",
    "fingerprint_changed": "Device fingerprint differs from the login baseline",
    "fingerprint_missing": "No device fingerprint was sent",
    "short_interval": "Request followed the previous one too quickly",
    "burst_pattern": "Several requests arrived in a tight burst",
    "sustained_burst": "Sustained high-speed request burst",
    "elevated_rate": "Too many requests in a short window",
    "request_rate": "Request rate matches automated scraping",
    "behavioral_anomaly": "Request timing is outside the normal browsing model",
    "session_revoked": "Session was already revoked",
    "device_changed": "This browser is not the one that signed in",
    "blocked_attacker": "A different device presented this session and was blocked",
    "forced_relogin": "A later anomaly revoked the session",
    "owner_otp_verified": "The original device confirmed the session",
}
