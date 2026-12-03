"""Drive a deployment through the four viva scenarios and print measured scores.

Usage:
    python attack_simulator.py
    python attack_simulator.py --url http://127.0.0.1:5000
    set TARGET_URL=https://your-app.vercel.app
    python attack_simulator.py
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

DEFAULT_URL = "http://127.0.0.1:5000"
UA_OK = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 SentinelDemo/1.0"
UA_MILD = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 MildDrift/2.0"
UA_STOLEN = "python-urllib/hijack-replay AegisProbe/0.1"
IP_OK = "10.4.12.18"
IP_STOLEN = "198.51.100.77"
FP_OK = hashlib.sha256(b"sentinel-demo-browser-a").hexdigest()
FP_STOLEN = hashlib.sha256(b"stolen-device-replay").hexdigest()


class TargetDown(RuntimeError):
    pass


def request(base: str, method: str, path: str, *, token=None, ua=None, ip=None, fp=None, body=None):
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
    req = urllib.request.Request(base.rstrip("/") + path, data=data, headers=headers, method=method)
    started = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=30) as response:
            raw = response.read()
            status = response.status
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        status = exc.code
    except urllib.error.URLError as exc:
        raise TargetDown(str(exc.reason)) from exc
    elapsed = (time.perf_counter() - started) * 1000
    payload = json.loads(raw.decode() or "{}")
    return status, payload, elapsed


def login(base, ua, ip, fp, username, password):
    status, payload, elapsed = request(
        base,
        "POST",
        "/api/login",
        ua=ua,
        ip=ip,
        fp=fp,
        body={"username": username, "password": password, "fingerprint": fp},
    )
    return status, payload, elapsed


def dashboard(base, token, ua, ip, fp):
    return request(base, "GET", "/api/dashboard", token=token, ua=ua, ip=ip, fp=fp)


def line(label, status, payload, elapsed):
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


def expect(condition, message):
    if not condition:
        raise AssertionError(message)


def run(base, username, password, pause):
    print(f"Target {base}")
    try:
        status, health, _ = request(base, "GET", "/api/health")
    except TargetDown as exc:
        print(f"Cannot reach {base}: {exc}")
        print("Start the app with: python app.py")
        return 2
    if status != 200 or not health.get("ok"):
        print(f"Health check failed: HTTP {status} {health}")
        return 2
    print(f"Health ok · database {health.get('database')} · users {health.get('users')}")

    print("\n[1] Legitimate login and normal browsing")
    status, payload, elapsed = login(base, UA_OK, IP_OK, FP_OK, username, password)
    line("login", status, payload, elapsed)
    expect(status == 200 and payload.get("token"), "legitimate login failed")
    token = payload["token"]
    legit = []
    for index in range(1, 4):
        time.sleep(pause)
        call = dashboard(base, token, UA_OK, IP_OK, FP_OK)
        legit.append(call)
        line(f"browse #{index}", *call)
        expect(call[1].get("decision") == "ALLOW", f"browse #{index} was not ALLOW")
        expect(call[1].get("risk_score") <= 39, f"browse #{index} score left the allow band")

    print("\n[2] Mild context change (User-Agent only)")
    time.sleep(pause)
    mild = dashboard(base, token, UA_MILD, IP_OK, FP_OK)
    line("changed user-agent", *mild)
    expect(mild[1].get("decision") == "STEP_UP", "mild change was not STEP-UP")
    expect(40 <= mild[1].get("risk_score", -1) <= 74, "mild score outside 40-74")
    expect("ua_changed" in (mild[1].get("reasons") or []), "mild change did not flag the User-Agent")
    otp = mild[1].get("demo_otp")

    print("\n[3] Stolen JWT (different IP, User-Agent, and fingerprint)")
    time.sleep(pause)
    stolen = dashboard(base, token, UA_STOLEN, IP_STOLEN, FP_STOLEN)
    line("replay from other context", *stolen)
    expect(stolen[0] == 403, "stolen replay was not HTTP 403")
    expect(stolen[1].get("decision") == "REVOKE", "stolen replay was not REVOKE")
    expect(stolen[1].get("risk_score", 0) >= 75, "stolen replay score below 75")
    for reason in ("ip_changed", "ua_changed", "fingerprint_changed"):
        expect(reason in (stolen[1].get("reasons") or []), f"stolen replay missing {reason}")

    print("\n[4] Burst scraping (concurrent requests, same context)")
    status, payload, elapsed = login(base, UA_OK, IP_OK, FP_OK, username, password)
    line("fresh login", status, payload, elapsed)
    expect(status == 200 and payload.get("token"), "burst login failed")
    burst_token = payload["token"]
    prime = dashboard(base, burst_token, UA_OK, IP_OK, FP_OK)
    line("priming browse", *prime)
    expect(prime[1].get("decision") == "ALLOW", "first scored request was penalised")
    expect(prime[1].get("risk_score") <= 39, "first scored request was not low risk")

    def wave(count: int):
        calls = []
        with ThreadPoolExecutor(max_workers=count) as pool:
            futures = [
                pool.submit(dashboard, base, burst_token, UA_OK, IP_OK, FP_OK)
                for _ in range(count)
            ]
            for future in as_completed(futures):
                calls.append(future.result())
        return calls

    burst = wave(16)
    for index, call in enumerate(burst, start=1):
        line(f"burst #{index}", *call)
    if not any(call[1].get("decision") == "REVOKE" for call in burst):
        # A second wave still counts: the rate window is shared across instances.
        follow = wave(12)
        for index, call in enumerate(follow, start=len(burst) + 1):
            line(f"burst #{index}", *call)
        burst.extend(follow)
    expect(any(call[1].get("decision") == "REVOKE" for call in burst), "burst never reached REVOKE")
    expect(max(call[1].get("risk_score") or 0 for call in burst) >= 75, "burst max score below 75")

    print("\n[5] Step-up OTP rebinds the new context")
    status, payload, elapsed = login(base, UA_OK, IP_OK, FP_OK, username, password)
    line("login", status, payload, elapsed)
    rebound_token = payload["token"]
    time.sleep(pause)
    primed = dashboard(base, rebound_token, UA_OK, IP_OK, FP_OK)
    line("priming browse", *primed)
    time.sleep(pause)
    challenge = dashboard(base, rebound_token, UA_MILD, IP_OK, FP_OK)
    line("mild drift", *challenge)
    code = challenge[1].get("demo_otp") or otp
    expect(code, "demo OTP was not returned; set DEMO_EXPOSE_OTP=1")
    status, verified, elapsed = request(
        base,
        "POST",
        "/api/step-up/verify",
        token=rebound_token,
        ua=UA_MILD,
        ip=IP_OK,
        fp=FP_OK,
        body={"otp": code},
    )
    line("submit otp", status, verified, elapsed)
    expect(status == 200 and verified.get("ok"), "OTP verification failed")
    time.sleep(pause)
    rebound = dashboard(base, rebound_token, UA_MILD, IP_OK, FP_OK)
    line("browse after rebind", *rebound)
    expect(rebound[1].get("decision") == "ALLOW", "rebound context was not allowed")
    expect(rebound[1].get("risk_score") <= 39, "rebound score left the allow band")

    rows = [
        scenario_row("Legit login + browsing", legit),
        scenario_row("Mild UA change", [mild]),
        scenario_row("Stolen JWT replay", [stolen]),
        scenario_row("Burst scraping", burst),
        scenario_row("After OTP rebind", [rebound]),
    ]
    print("\nMeasured summary")
    print_table(rows)
    print("All scenario checks passed.")
    return 0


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
    except AssertionError as exc:
        print(f"\nCHECK FAILED: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
