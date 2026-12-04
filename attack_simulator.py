"""Drive a deployment through the four viva scenarios and print measured scores.

Usage:
    python attack_simulator.py
    python attack_simulator.py --url http://127.0.0.1:5000
    set TARGET_URL=https://your-app.vercel.app
    python attack_simulator.py

The burst uses a handful of keep-alive connections. One handshake timeout
is retried once and then recorded. The summary table is printed either way.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import socket
import ssl
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse

DEFAULT_URL = "http://127.0.0.1:5000"
UA_OK = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 SentinelDemo/1.0"
UA_MILD = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 MildDrift/2.0"
UA_STOLEN = "python-urllib/hijack-replay AegisProbe/0.1"
IP_OK = "10.4.12.18"
IP_STOLEN = "198.51.100.77"
FP_OK = hashlib.sha256(b"sentinel-demo-browser-a").hexdigest()
FP_STOLEN = hashlib.sha256(b"stolen-device-replay").hexdigest()
BURST_WORKERS = 5
BURST_REQUESTS = 16
REQUEST_TIMEOUT = 20

_RETRYABLE = (
    TimeoutError,
    socket.timeout,
    ssl.SSLError,
    ConnectionError,
    http.client.RemoteDisconnected,
    http.client.BadStatusLine,
    http.client.CannotSendRequest,
    http.client.ResponseNotReady,
)


class Client:
    """One keep-alive connection. Safe for a single thread."""

    def __init__(self, base: str, timeout: float = REQUEST_TIMEOUT):
        parsed = urlparse(base)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError(f"Need an http(s) URL, got {base}")
        self.scheme = parsed.scheme
        self.host = parsed.hostname
        self.port = parsed.port or (443 if parsed.scheme == "https" else 80)
        self.prefix = parsed.path.rstrip("/")
        self.timeout = timeout
        self.conn: http.client.HTTPConnection | None = None

    def close(self) -> None:
        if self.conn is not None:
            try:
                self.conn.close()
            except Exception:
                pass
            self.conn = None

    def _open(self) -> http.client.HTTPConnection:
        if self.conn is None:
            if self.scheme == "https":
                self.conn = http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout)
            else:
                self.conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        return self.conn

    def call(self, method: str, path: str, *, token=None, ua=None, ip=None, fp=None, body=None):
        headers = {"Accept": "application/json", "X-Requested-With": "fetch"}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if ua:
            headers["User-Agent"] = ua
        if ip:
            headers["X-Forwarded-For"] = ip
            # Vercel replaces X-Forwarded-For with the TCP client. This header is
            # the address the demo is allowed to move on purpose.
            headers["X-Simulated-IP"] = ip
        if fp:
            headers["X-Device-Fingerprint"] = fp
        target = self.prefix + path
        last_error = None
        for attempt in range(2):
            started = time.perf_counter()
            try:
                conn = self._open()
                conn.request(method, target, body=data, headers=headers)
                response = conn.getresponse()
                raw = response.read()
                elapsed = (time.perf_counter() - started) * 1000
                try:
                    payload = json.loads(raw.decode() or "{}")
                except json.JSONDecodeError:
                    payload = {"ok": False, "error": "bad_json", "reasons": []}
                if not isinstance(payload, dict):
                    payload = {"ok": False, "error": "bad_json", "reasons": []}
                return response.status, payload, elapsed
            except _RETRYABLE as exc:
                elapsed = (time.perf_counter() - started) * 1000
                self.close()
                last_error = exc
                # One fresh handshake. A stale keep-alive socket uses the same retry.
                if attempt == 0:
                    continue
                return _error_result(exc, elapsed)
            except Exception as exc:
                elapsed = (time.perf_counter() - started) * 1000
                self.close()
                return _error_result(exc, elapsed)
        return _error_result(last_error, 0.0)


def _error_result(exc, elapsed: float):
    message = str(getattr(exc, "reason", None) or exc or "connection error")
    return (
        0,
        {
            "ok": False,
            "error": "connection_error",
            "message": message,
            "reasons": [],
        },
        elapsed,
    )


def line(label, status, payload, elapsed):
    if status == 0:
        message = payload.get("message") or payload.get("error") or "connection error"
        print(f"  {label:<28} ERROR   {elapsed:7.1f} ms  {message}")
        return
    score = payload.get("risk_score")
    decision = payload.get("decision") or payload.get("error") or ("OK" if payload.get("ok") else "?")
    reasons = ",".join(payload.get("reasons") or [])
    score_text = "—" if score is None else str(score)
    print(
        f"  {label:<28} HTTP {status:<3} {decision:<8} score {score_text:<4} "
        f"{elapsed:7.1f} ms  {reasons}"
    )


def average(scores):
    usable = [score for score in scores if score is not None]
    if not usable:
        return None
    return round(sum(usable) / len(usable), 1)


def strongest(decisions):
    if "REVOKE" in decisions:
        return "REVOKE"
    if "STEP_UP" in decisions:
        return "STEP_UP"
    if "ALLOW" in decisions:
        return "ALLOW"
    return decisions[-1] if decisions else "—"


def scenario_row(name, calls):
    scores = [payload.get("risk_score") for _, payload, _ in calls]
    decisions = [payload.get("decision") for _, payload, _ in calls if payload.get("decision")]
    usable = [score for score in scores if score is not None]
    return {
        "name": name,
        "requests": len(calls),
        "avg": average(scores),
        "max": max(usable) if usable else None,
        "min": min(usable) if usable else None,
        "outcome": strongest(decisions),
        "calls": calls,
    }


def print_table(rows):
    headers = ("Scenario", "Reqs", "Min", "Avg", "Max", "Outcome")
    data = []
    for row in rows:
        data.append(
            (
                row["name"],
                str(row["requests"]),
                "—" if row["min"] is None else str(row["min"]),
                "—" if row["avg"] is None else str(row["avg"]),
                "—" if row["max"] is None else str(row["max"]),
                row["outcome"],
            )
        )
    widths = [len(header) for header in headers]
    for item in data:
        for index, value in enumerate(item):
            widths[index] = max(widths[index], len(value))

    def fmt(values):
        return "  ".join(value.ljust(widths[index]) for index, value in enumerate(values))

    print()
    print(fmt(headers))
    print(fmt(tuple("-" * width for width in widths)))
    for item in data:
        print(fmt(item))
    print()


def burst_wave(base: str, token: str, count: int, workers: int = BURST_WORKERS):
    """Send ``count`` dashboard reads over ``workers`` reused connections.

    A handshake timeout or dropped socket is retried once inside the client.
    Anything still failing is an error row, not an exception.
    """
    chunks: list[list[int]] = [[] for _ in range(workers)]
    for index in range(count):
        chunks[index % workers].append(index)

    def run_chunk(indexes: list[int]):
        client = Client(base)
        out = []
        try:
            for index in indexes:
                call = client.call(
                    "GET",
                    "/api/dashboard",
                    token=token,
                    ua=UA_OK,
                    ip=IP_OK,
                    fp=FP_OK,
                )
                out.append((index, call))
        except Exception as exc:
            done = {index for index, _ in out}
            for index in indexes:
                if index not in done:
                    out.append((index, _error_result(exc, 0.0)))
        finally:
            client.close()
        return out

    results: list[tuple | None] = [None] * count
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(run_chunk, chunk) for chunk in chunks if chunk]
        for future in as_completed(futures):
            try:
                pairs = future.result()
            except Exception as exc:
                pairs = []
                # The worker itself died. Fill happens below for missing indexes.
                sys.stderr.write(f"  burst worker failed: {exc}\n")
            for index, call in pairs:
                results[index] = call
    calls = []
    for index, call in enumerate(results):
        if call is None:
            call = _error_result(RuntimeError("worker produced no result"), 0.0)
        calls.append(call)
    return calls


def run(base, username, password, pause):
    print(f"Target {base}")
    client = Client(base)
    failures: list[str] = []
    partial: dict[str, list] = {}

    def check(condition, message) -> bool:
        if not condition:
            failures.append(message)
            return False
        return True

    try:
        status, health, _ = client.call("GET", "/api/health")
        if status == 0:
            print(f"Cannot reach {base}: {health.get('message') or health.get('error')}")
            print("Start the app with: python app.py")
            return 2
        if status != 200 or not health.get("ok"):
            print(f"Health check failed: HTTP {status} {health}")
            return 2
        print(f"Health ok · database {health.get('database')} · users {health.get('users')}")

        print("\n[1] Legitimate login and normal browsing")
        status, payload, elapsed = client.call(
            "POST",
            "/api/login",
            ua=UA_OK,
            ip=IP_OK,
            fp=FP_OK,
            body={"username": username, "password": password, "fingerprint": FP_OK},
        )
        line("login", status, payload, elapsed)
        token = payload.get("token") if status == 200 else None
        if not check(status == 200 and token, "legitimate login failed"):
            return 1
        legit = []
        for index in range(1, 4):
            time.sleep(pause)
            call = client.call("GET", "/api/dashboard", token=token, ua=UA_OK, ip=IP_OK, fp=FP_OK)
            legit.append(call)
            line(f"browse #{index}", *call)
            check(call[1].get("decision") == "ALLOW", f"browse #{index} was not ALLOW")
            check(call[0] != 0 and (call[1].get("risk_score") or 0) <= 39, f"browse #{index} score left the allow band")
        partial["Legit login + browsing"] = legit

        print("\n[2] Mild context change (User-Agent only)")
        time.sleep(pause)
        mild = client.call("GET", "/api/dashboard", token=token, ua=UA_MILD, ip=IP_OK, fp=FP_OK)
        line("changed user-agent", *mild)
        check(mild[1].get("decision") == "STEP_UP", "mild change was not STEP-UP")
        score = mild[1].get("risk_score")
        check(score is not None and 40 <= score <= 74, "mild score outside 40-74")
        check("ua_changed" in (mild[1].get("reasons") or []), "mild change did not flag the User-Agent")
        partial["Mild UA change"] = [mild]
        otp = mild[1].get("demo_otp")

        print("\n[3] Stolen JWT (different IP, User-Agent, and fingerprint)")
        time.sleep(pause)
        stolen = client.call("GET", "/api/dashboard", token=token, ua=UA_STOLEN, ip=IP_STOLEN, fp=FP_STOLEN)
        line("replay from other context", *stolen)
        check(stolen[0] == 403, "stolen replay was not HTTP 403")
        check(stolen[1].get("decision") == "REVOKE", "stolen replay was not REVOKE")
        check(not stolen[1].get("demo_otp"), "stolen replay offered an OTP to the attacker")
        check((stolen[1].get("risk_score") or 0) >= 75, "stolen replay score below 75")
        for reason in ("ip_changed", "ua_changed", "fingerprint_changed"):
            check(reason in (stolen[1].get("reasons") or []), f"stolen replay missing {reason}")
        partial["Stolen JWT replay"] = [stolen]

        print(f"\n[4] Burst scraping ({BURST_WORKERS} keep-alive connections)")
        status, payload, elapsed = client.call(
            "POST",
            "/api/login",
            ua=UA_OK,
            ip=IP_OK,
            fp=FP_OK,
            body={"username": username, "password": password, "fingerprint": FP_OK},
        )
        line("fresh login", status, payload, elapsed)
        burst_token = payload.get("token") if status == 200 else None
        if not check(status == 200 and burst_token, "burst login failed"):
            return 1
        prime = client.call("GET", "/api/dashboard", token=burst_token, ua=UA_OK, ip=IP_OK, fp=FP_OK)
        line("priming browse", *prime)
        check(prime[1].get("decision") == "ALLOW", "first scored request was penalised")
        check(prime[0] != 0 and (prime[1].get("risk_score") or 99) <= 39, "first scored request was not low risk")

        burst = burst_wave(base, burst_token, BURST_REQUESTS)
        for index, call in enumerate(burst, start=1):
            line(f"burst #{index}", *call)
        if not any(call[1].get("decision") == "REVOKE" for call in burst):
            follow = burst_wave(base, burst_token, 12)
            for index, call in enumerate(follow, start=len(burst) + 1):
                line(f"burst #{index}", *call)
            burst.extend(follow)
        partial["Burst scraping"] = burst
        scored = [call[1].get("risk_score") for call in burst if call[1].get("risk_score") is not None]
        check(any(call[1].get("decision") == "REVOKE" for call in burst), "burst never reached REVOKE")
        check(bool(scored) and max(scored) >= 75, "burst max score below 75")

        print("\n[5] Step-up OTP rebinds the new context")
        status, payload, elapsed = client.call(
            "POST",
            "/api/login",
            ua=UA_OK,
            ip=IP_OK,
            fp=FP_OK,
            body={"username": username, "password": password, "fingerprint": FP_OK},
        )
        line("login", status, payload, elapsed)
        rebound_token = payload.get("token") if status == 200 else None
        if check(status == 200 and rebound_token, "rebind login failed"):
            time.sleep(pause)
            primed = client.call("GET", "/api/dashboard", token=rebound_token, ua=UA_OK, ip=IP_OK, fp=FP_OK)
            line("priming browse", *primed)
            time.sleep(pause)
            challenge = client.call("GET", "/api/dashboard", token=rebound_token, ua=UA_MILD, ip=IP_OK, fp=FP_OK)
            line("mild drift", *challenge)
            code = challenge[1].get("demo_otp") or otp
            check(bool(code), "demo OTP was not returned; set DEMO_EXPOSE_OTP=1")
            if code:
                status, verified, elapsed = client.call(
                    "POST",
                    "/api/step-up/verify",
                    token=rebound_token,
                    ua=UA_MILD,
                    ip=IP_OK,
                    fp=FP_OK,
                    body={"otp": code},
                )
                line("submit otp", status, verified, elapsed)
                check(status == 200 and verified.get("ok"), "OTP verification failed")
                time.sleep(pause)
                rebound = client.call("GET", "/api/dashboard", token=rebound_token, ua=UA_MILD, ip=IP_OK, fp=FP_OK)
                line("browse after rebind", *rebound)
                partial["After OTP rebind"] = [rebound]
                check(rebound[1].get("decision") == "ALLOW", "rebound context was not allowed")
                check(
                    rebound[0] != 0 and (rebound[1].get("risk_score") or 99) <= 39,
                    "rebound score left the allow band",
                )

        print("\n[6] Hijack: block the new device, OTP to the owner, then force re-login")
        status, payload, elapsed = client.call(
            "POST",
            "/api/login",
            ua=UA_OK,
            ip=IP_OK,
            fp=FP_OK,
            body={"username": username, "password": password, "fingerprint": FP_OK},
        )
        line("login", status, payload, elapsed)
        owner_token = payload.get("token") if status == 200 else None
        if check(status == 200 and owner_token, "hijack-flow login failed"):
            time.sleep(pause)
            primed = client.call("GET", "/api/dashboard", token=owner_token, ua=UA_OK, ip=IP_OK, fp=FP_OK)
            line("owner browse", *primed)
            check(primed[1].get("decision") == "ALLOW", "owner browse was not ALLOW")
            time.sleep(pause)
            blocked = client.call("GET", "/api/dashboard", token=owner_token, ua=UA_STOLEN, ip=IP_STOLEN, fp=FP_STOLEN)
            line("attacker replay", *blocked)
            check(blocked[0] == 403, "attacker was not blocked")
            check(not blocked[1].get("demo_otp"), "attacker received a demo OTP")
            check((blocked[1].get("risk_score") or 0) >= 75, "attacker score below 75")
            attacker_label = blocked[1].get("label")
            check(attacker_label == "Dangerous", "attacker label did not match a 75+ score")
            time.sleep(pause)
            owner = client.call("GET", "/api/dashboard", token=owner_token, ua=UA_OK, ip=IP_OK, fp=FP_OK)
            line("owner alert", *owner)
            alert = owner[1].get("owner_alert") or {}
            code = alert.get("demo_otp")
            check(owner[0] == 200 and owner[1].get("decision") == "ALLOW", "owner was not still allowed")
            check(bool(code), "owner did not receive the demo OTP")
            check("another device" in (alert.get("message") or ""), "owner alert did not name the other device")
            partial["Hijack blocked, OTP to owner"] = [blocked, owner]
            if code:
                status, verified, elapsed = client.call(
                    "POST",
                    "/api/step-up/verify",
                    token=owner_token,
                    ua=UA_OK,
                    ip=IP_OK,
                    fp=FP_OK,
                    body={"otp": code},
                )
                line("owner confirms", status, verified, elapsed)
                rotated = verified.get("token")
                check(status == 200 and verified.get("ok") and rotated, "owner OTP did not rotate the token")
                dead = client.call("GET", "/api/dashboard", token=owner_token, ua=UA_STOLEN, ip=IP_STOLEN, fp=FP_STOLEN)
                line("old token", *dead)
                check(dead[0] in {401, 403}, "attacker's old token was still accepted")
                if rotated:
                    time.sleep(pause)
                    alive = client.call("GET", "/api/dashboard", token=rotated, ua=UA_OK, ip=IP_OK, fp=FP_OK)
                    line("rotated session", *alive)
                    check(alive[1].get("decision") == "ALLOW", "rotated session was not allowed")
                    time.sleep(pause)
                    again = client.call("GET", "/api/dashboard", token=rotated, ua=UA_STOLEN, ip=IP_STOLEN, fp=FP_STOLEN)
                    line("second hijack", *again)
                    check(again[0] == 403, "second hijack was not blocked")
                    check("Sign in again" in (again[1].get("message") or ""), "second hijack did not force re-login")
                    follow = client.call("GET", "/api/dashboard", token=rotated, ua=UA_OK, ip=IP_OK, fp=FP_OK)
                    line("owner after revoke", *follow)
                    check(follow[0] == 403, "owner was not forced to re-login")
                    check("Sign in again" in (follow[1].get("message") or ""), "owner revoke message missing")
                    partial["Forced re-login"] = [again, follow]
    except Exception as exc:
        failures.append(f"{type(exc).__name__}: {exc}")
    finally:
        client.close()
        order = (
            "Legit login + browsing",
            "Mild UA change",
            "Stolen JWT replay",
            "Burst scraping",
            "After OTP rebind",
            "Hijack blocked, OTP to owner",
            "Forced re-login",
        )
        rows = [scenario_row(name, partial[name]) for name in order if partial.get(name)]
        if rows:
            print("\nMeasured summary")
            print_table(rows)
        if failures:
            print("CHECK FAILED:")
            for message in failures:
                print(f"  {message}")
        elif rows:
            print("All scenario checks passed.")
    return 1 if failures else 0


def parse_args(argv):
    parser = argparse.ArgumentParser(description="Demonstrate session-hijack decisions against a running Aegis deployment.")
    parser.add_argument("url_pos", nargs="?", help="Base URL, same as --url")
    parser.add_argument("--url", help="Deployment base URL (default %(default)s or TARGET_URL)")
    parser.add_argument("--username", default=os.environ.get("DEMO_USERNAME", "karan"))
    parser.add_argument("--password", default=os.environ.get("DEMO_PASSWORD", "Password@123"))
    parser.add_argument("--pause", type=float, default=1.25, help="Seconds between legitimate requests")
    args = parser.parse_args(argv)
    args.url = args.url or args.url_pos or os.environ.get("TARGET_URL") or os.environ.get("BASE_URL") or DEFAULT_URL
    return args


def main(argv=None):
    args = parse_args(argv if argv is not None else sys.argv[1:])
    try:
        return run(args.url, args.username, args.password, args.pause)
    except Exception as exc:
        print(f"\nCHECK FAILED: {type(exc).__name__}: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
