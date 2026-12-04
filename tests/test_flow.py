import json
import os
import tempfile
import time
import unittest

os.environ["SQLITE_PATH"] = os.path.join(tempfile.mkdtemp(prefix="aegis-"), "test.db")
os.environ["JWT_SECRET"] = "unit-test-secret"
os.environ["DEMO_EXPOSE_OTP"] = "1"
os.environ.pop("DATABASE_URL", None)
os.environ.pop("VERCEL", None)

import app as appmod  # noqa: E402

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AegisTest/1.0"
UA_OTHER = "Mozilla/5.0 (X11; Linux x86_64) AegisTest/2.0"
IP = "203.0.113.10"
IP_OTHER = "203.0.113.99"
FP = "a" * 64
FP_OTHER = "b" * 64


class FlowTests(unittest.TestCase):
    def setUp(self):
        self.client = appmod.app.test_client()

    def auth_headers(self, token, ua=UA, ip=IP, fp=FP):
        return {
            "Authorization": f"Bearer {token}",
            "User-Agent": ua,
            "X-Forwarded-For": ip,
            "X-Device-Fingerprint": fp,
            "Accept": "application/json",
        }

    def login(self, username="karan", password="Password@123", ua=UA, ip=IP, fp=FP):
        response = self.client.post(
            "/api/login",
            json={"username": username, "password": password, "fingerprint": fp},
            headers={"User-Agent": ua, "X-Forwarded-For": ip, "Accept": "application/json"},
        )
        self.assertEqual(response.status_code, 200, response.get_json())
        return response.get_json()["token"]

    def dash(self, token, **kwargs):
        return self.client.get("/api/dashboard", headers=self.auth_headers(token, **kwargs))

    def test_login_accepts_json_body_without_json_content_type(self):
        response = self.client.post(
            "/api/login",
            data=json.dumps({"username": "karan", "password": "Password@123", "fingerprint": FP}),
            headers={
                "Content-Type": "text/plain",
                "Accept": "application/json",
                "User-Agent": UA,
                "X-Forwarded-For": IP,
            },
        )
        self.assertEqual(response.status_code, 200, response.get_json())

    def test_simulated_ip_overrides_forwarded_for(self):
        token = self.login()
        response = self.client.get(
            "/api/dashboard",
            headers={
                **self.auth_headers(token),
                "X-Forwarded-For": "198.51.100.20",
                "X-Simulated-IP": IP,
            },
        )
        body = response.get_json()
        self.assertEqual(response.status_code, 200, body)
        self.assertTrue(body["signals"]["ip_match"])

    def test_health_and_bad_password(self):
        health = self.client.get("/api/health")
        self.assertEqual(health.status_code, 200)
        self.assertGreaterEqual(health.get_json()["users"], 2)
        bad = self.client.post("/api/login", json={"username": "karan", "password": "nope"})
        self.assertEqual(bad.status_code, 401)

    def test_signup_login_and_access_control(self):
        created = self.client.post(
            "/api/signup",
            json={
                "username": "nova_user",
                "email": "nova@example.com",
                "password": "River99stone",
                "confirm": "River99stone",
                "fingerprint": FP,
            },
            headers={"User-Agent": UA, "X-Forwarded-For": IP, "Accept": "application/json"},
        )
        self.assertEqual(created.status_code, 200, created.get_json())
        token = created.get_json()["token"]
        dashboard = self.dash(token)
        self.assertEqual(dashboard.status_code, 200, dashboard.get_json())
        self.assertEqual(dashboard.get_json()["decision"], "ALLOW")
        self.assertEqual(dashboard.get_json()["user"]["username"], "nova_user")
        self.assertEqual(self.client.get("/admin", headers=self.auth_headers(token)).status_code, 403)
        self.assertEqual(
            self.client.get("/api/admin/overview", headers=self.auth_headers(token)).status_code,
            403,
        )
        duplicate = self.client.post(
            "/api/signup",
            json={
                "username": "nova_user",
                "password": "River99stone",
                "confirm": "River99stone",
                "fingerprint": FP,
            },
            headers={"Accept": "application/json"},
        )
        self.assertEqual(duplicate.status_code, 400)
        self.assertEqual(duplicate.get_json()["fields"]["username"], "That username is taken")
        weak = self.client.post(
            "/api/signup",
            json={"username": "other_user", "password": "short", "confirm": "short"},
            headers={"Accept": "application/json"},
        )
        self.assertEqual(weak.status_code, 400)
        self.assertIn("password", weak.get_json()["fields"])
        mismatch = self.client.post(
            "/api/signup",
            json={"username": "other_user", "password": "River99stone", "confirm": "River99stoneX"},
            headers={"Accept": "application/json"},
        )
        self.assertEqual(mismatch.status_code, 400)
        self.assertIn("confirm", mismatch.get_json()["fields"])

    def test_unknown_page_is_404(self):
        response = self.client.get("/no-such-page", headers={"Accept": "text/html"})
        self.assertEqual(response.status_code, 404)
        self.assertIn("Not found", response.get_data(as_text=True))
        self.assertIsNone(response.headers.get("Location"))

    def test_browser_dashboard_redirects_to_login(self):
        response = self.client.get("/dashboard", headers={"Accept": "text/html"})
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers["Location"].startswith("/login"))
        landing = self.client.get("/")
        self.assertEqual(landing.status_code, 200)
        self.assertIn("Sign up", landing.get_data(as_text=True))
        self.assertNotIn("Vishal", landing.get_data(as_text=True))

    def test_browser_form_login_renders_dashboard(self):
        response = self.client.post(
            "/api/login",
            data={"username": "karan", "password": "Password@123", "fingerprint": FP},
            headers={"User-Agent": UA, "X-Forwarded-For": IP, "Accept": "text/html"},
        )
        self.assertEqual(response.status_code, 302, response.get_data(as_text=True))
        page = self.client.get(
            response.headers["Location"],
            headers={"User-Agent": UA, "X-Forwarded-For": IP, "Accept": "text/html"},
        )
        self.assertEqual(page.status_code, 200, page.get_data(as_text=True)[:500])
        self.assertIn("2,48,930.75", page.get_data(as_text=True))
        self.assertIn("ALLOW", page.get_data(as_text=True))

    def test_cookie_fingerprint_matches_without_header(self):
        token = self.login()
        self.client.set_cookie("device_fp", FP)
        response = self.client.get(
            "/api/dashboard",
            headers={
                "Authorization": f"Bearer {token}",
                "User-Agent": UA,
                "X-Forwarded-For": IP,
                "Accept": "application/json",
            },
        )
        body = response.get_json()
        self.assertEqual(response.status_code, 200, body)
        self.assertEqual(body["decision"], "ALLOW")
        self.assertTrue(body["signals"]["fp_match"])
        self.assertTrue(body["signals"]["first_request"])

    def test_context_and_admin_revoke(self):
        token = self.login()
        time.sleep(0.35)
        allowed = self.dash(token)
        self.assertEqual(allowed.get_json()["decision"], "ALLOW")
        time.sleep(0.35)
        mild = self.dash(token, ua=UA_OTHER)
        self.assertEqual(mild.status_code, 401)
        self.assertEqual(mild.get_json()["decision"], "STEP_UP")
        code = mild.get_json()["demo_otp"]
        time.sleep(0.35)
        stolen = self.dash(token, ua=UA_OTHER, ip=IP_OTHER, fp=FP_OTHER)
        self.assertEqual(stolen.status_code, 403)
        self.assertEqual(stolen.get_json()["decision"], "REVOKE")
        self.assertGreaterEqual(stolen.get_json()["risk_score"], 75)

        admin = self.login("admin", "Admin@123", ua="AdminBrowser/1.0", ip="10.1.1.1", fp="c" * 64)
        overview = self.client.get("/api/admin/overview", headers=self.auth_headers(admin, ua="AdminBrowser/1.0", ip="10.1.1.1", fp="c" * 64))
        self.assertEqual(overview.status_code, 200, overview.get_json())
        self.assertTrue(overview.get_json()["telemetry"])
        denied = self.client.get("/admin", headers=self.auth_headers(token))
        self.assertEqual(denied.status_code, 403)

        customer = self.login()
        verified = self.client.post(
            "/api/step-up/verify",
            json={"otp": "000000"},
            headers=self.auth_headers(customer),
        )
        self.assertEqual(verified.status_code, 400)

        # A fresh mild challenge can be completed and then reused from the new UA.
        time.sleep(0.35)
        self.dash(customer)
        time.sleep(0.35)
        challenge = self.dash(customer, ua=UA_OTHER)
        self.assertEqual(challenge.get_json()["decision"], "STEP_UP")
        page_headers = self.auth_headers(customer, ua=UA_OTHER)
        page_headers["Accept"] = "text/html"
        page = self.client.get("/step-up", headers=page_headers)
        self.assertEqual(page.status_code, 200)
        self.assertIn(challenge.get_json()["demo_otp"], page.get_data(as_text=True))
        ok = self.client.post(
            "/api/step-up/verify",
            json={"otp": challenge.get_json()["demo_otp"]},
            headers=self.auth_headers(customer, ua=UA_OTHER),
        )
        self.assertEqual(ok.status_code, 200, ok.get_json())
        time.sleep(0.35)
        rebound = self.dash(customer, ua=UA_OTHER)
        self.assertEqual(rebound.get_json()["decision"], "ALLOW")

    def test_shared_rate_window_accumulates(self):
        import shared_state

        total = 0
        now = time.time()
        for offset in range(8):
            total = shared_state.observe_rate("rate-window-test", now + offset)
        self.assertGreaterEqual(total, 8)

    def test_one_second_gaps_still_revoke(self):
        token = self.login(ua="SlowLink/1.0", ip="10.8.8.8", fp="e" * 64)
        decisions = []
        for _ in range(9):
            if decisions:
                time.sleep(0.9)
            response = self.dash(token, ua="SlowLink/1.0", ip="10.8.8.8", fp="e" * 64)
            decisions.append(response.get_json().get("decision"))
        self.assertEqual(decisions[0], "ALLOW")
        self.assertIn("REVOKE", decisions)

    def test_burst_eventually_revokes(self):
        token = self.login(ua="BurstBrowser/1.0", ip="10.9.9.9", fp="d" * 64)
        decisions = []
        for _ in range(16):
            response = self.dash(token, ua="BurstBrowser/1.0", ip="10.9.9.9", fp="d" * 64)
            decisions.append(response.get_json().get("decision"))
        self.assertEqual(decisions[0], "ALLOW")
        self.assertIn("REVOKE", decisions)


    def test_monitor_telemetry_dashboard_and_demo_otp(self):
        import database
        import re

        token = self.login(ua="MonitorBrowser/1.0", ip="10.4.4.4", fp="9" * 64)
        time.sleep(0.4)
        allowed = self.dash(token, ua="MonitorBrowser/1.0", ip="10.4.4.4", fp="9" * 64)
        self.assertEqual(allowed.get_json()["decision"], "ALLOW")

        admin = self.login("admin", "Admin@123", ua="AdminBrowser/2.0", ip="10.4.4.5", fp="8" * 64)
        admin_headers = self.auth_headers(admin, ua="AdminBrowser/2.0", ip="10.4.4.5", fp="8" * 64)
        overview = self.client.get("/api/admin/overview", headers=admin_headers)
        self.assertEqual(overview.status_code, 200, overview.get_json())
        payload = overview.get_json()
        self.assertTrue(payload["sessions"])
        self.assertTrue(payload["telemetry"])
        self.assertTrue(any(row["endpoint"] == "/api/dashboard" for row in payload["telemetry"]))
        for event in payload["telemetry"]:
            score = event["risk_score"]
            if score is None:
                continue
            self.assertEqual(event["decision"], appmod.aligned_decision(score, event["decision"]))
            if score <= 39:
                self.assertEqual(event["decision"], "ALLOW")
            elif score <= 74:
                self.assertEqual(event["decision"], "STEP_UP")
            else:
                self.assertEqual(event["decision"], "REVOKE")

        sessions_page = self.client.get("/admin/sessions", headers=admin_headers)
        self.assertEqual(sessions_page.status_code, 200)
        self.assertIn("SOC Security Monitor", sessions_page.get_data(as_text=True))
        self.assertIn("/admin/telemetry", sessions_page.get_data(as_text=True))
        telemetry_page = self.client.get("/admin/telemetry", headers=admin_headers)
        self.assertEqual(telemetry_page.status_code, 200)
        self.assertIn("Live Telemetry", telemetry_page.get_data(as_text=True))
        self.assertEqual(
            self.client.get("/admin/telemetry", headers=self.auth_headers(token, ua="MonitorBrowser/1.0", ip="10.4.4.4", fp="9" * 64)).status_code,
            403,
        )
        filtered = self.client.get("/api/admin/overview?user=karan&decision=ALLOW", headers=admin_headers)
        self.assertEqual(filtered.status_code, 200)
        for event in filtered.get_json()["telemetry"]:
            self.assertEqual(event["username"], "karan")
            self.assertEqual(event["decision"], "ALLOW")

        time.sleep(0.4)
        html_headers = self.auth_headers(token, ua="MonitorBrowser/1.0", ip="10.4.4.4", fp="9" * 64)
        html_headers["Accept"] = "text/html"
        dashboard = self.client.get("/dashboard", headers=html_headers)
        self.assertEqual(dashboard.status_code, 200, dashboard.get_data(as_text=True)[:300])
        dashboard_html = dashboard.get_data(as_text=True)
        self.assertIn("How it works", dashboard_html)
        self.assertIn("9" * 12, dashboard_html)
        self.assertIn("0–39 ALLOW", dashboard_html)

        time.sleep(0.4)
        challenge = self.dash(token, ua=UA_OTHER, ip="10.4.4.4", fp="9" * 64)
        self.assertEqual(challenge.status_code, 401)
        self.assertEqual(challenge.get_json()["decision"], "STEP_UP")
        code = challenge.get_json()["demo_otp"]
        step_headers = self.auth_headers(token, ua=UA_OTHER, ip="10.4.4.4", fp="9" * 64)
        step_headers["Accept"] = "text/html"
        step = self.client.get("/step-up", headers=step_headers)
        step_html = step.get_data(as_text=True)
        self.assertEqual(step.status_code, 200)
        self.assertIn("Demo OTP", step_html)
        self.assertRegex(step_html, r'id="demo-otp">\d{6}<')
        self.assertIn(code, step_html)
        self.assertNotIn(">None<", step_html)

        database.execute(
            "UPDATE sessions SET otp_code = NULL, otp_expires = NULL WHERE username = ? AND pending_step_up = 1",
            ("karan",),
        )
        regenerated = self.client.get("/step-up", headers=step_headers)
        regenerated_html = regenerated.get_data(as_text=True)
        self.assertEqual(regenerated.status_code, 200)
        self.assertRegex(regenerated_html, r'id="demo-otp">\d{6}<')
        new_code = re.search(r'id="demo-otp">(\d{6})<', regenerated_html).group(1)

        wrong = self.client.post(
            "/api/step-up/verify",
            json={"otp": "000000"},
            headers=self.auth_headers(token, ua=UA_OTHER, ip="10.4.4.4", fp="9" * 64),
        )
        self.assertEqual(wrong.status_code, 401)
        self.assertIn("Incorrect", wrong.get_json()["message"])

        target = next(row for row in overview.get_json()["sessions"] if row["username"] == "karan" and row["active"])
        revoked = self.client.post(
            f"/api/admin/sessions/{target['id']}/revoke",
            headers=admin_headers,
        )
        self.assertEqual(revoked.status_code, 200, revoked.get_json())
        blocked = self.dash(token, ua="MonitorBrowser/1.0", ip="10.4.4.4", fp="9" * 64)
        self.assertEqual(blocked.status_code, 403)
        self.assertEqual(blocked.get_json()["decision"], "REVOKE")
        notice = appmod.app.test_client().get("/login?revoked=1")
        self.assertIn("This session was revoked", notice.get_data(as_text=True))
        self.assertNotEqual(new_code, "000000")

    def test_hijack_alerts_owner_then_second_attempt_revokes(self):
        token = self.login(ua="OwnerBrowser/1.0", ip="10.6.6.6", fp="1" * 64)
        time.sleep(0.4)
        first = self.dash(token, ua="OwnerBrowser/1.0", ip="10.6.6.6", fp="1" * 64)
        self.assertEqual(first.status_code, 200, first.get_json())
        self.assertEqual(first.get_json()["label"], "Safe")
        time.sleep(0.4)
        stolen = self.dash(token, ua=UA_OTHER, ip=IP_OTHER, fp=FP_OTHER)
        body = stolen.get_json()
        self.assertEqual(stolen.status_code, 403, body)
        self.assertGreaterEqual(body["risk_score"], 75)
        self.assertEqual(body["decision"], "REVOKE")
        self.assertEqual(body["label"], "Dangerous")
        self.assertNotIn("demo_otp", body)
        self.assertIn("blocked", body["message"].lower())
        time.sleep(0.4)
        owner = self.dash(token, ua="OwnerBrowser/1.0", ip="10.6.6.6", fp="1" * 64)
        owner_body = owner.get_json()
        self.assertEqual(owner.status_code, 200, owner_body)
        self.assertEqual(owner_body["decision"], "ALLOW")
        alert = owner_body["owner_alert"]
        self.assertIn("another device", alert["message"])
        self.assertIn(IP_OTHER, alert["message"])
        self.assertRegex(alert["demo_otp"], r"^\d{6}$")
        wrong = self.client.post(
            "/api/step-up/verify",
            json={"otp": "000000"},
            headers=self.auth_headers(token, ua="OwnerBrowser/1.0", ip="10.6.6.6", fp="1" * 64),
        )
        self.assertEqual(wrong.status_code, 401)
        self.assertIn("Incorrect", wrong.get_json()["message"])
        verified = self.client.post(
            "/api/step-up/verify",
            json={"otp": alert["demo_otp"]},
            headers=self.auth_headers(token, ua="OwnerBrowser/1.0", ip="10.6.6.6", fp="1" * 64),
        )
        self.assertEqual(verified.status_code, 200, verified.get_json())
        rotated = verified.get_json()["token"]
        self.assertTrue(rotated)
        self.assertNotEqual(rotated, token)
        dead = self.dash(token, ua=UA_OTHER, ip=IP_OTHER, fp=FP_OTHER)
        self.assertIn(dead.status_code, (401, 403))
        time.sleep(0.4)
        alive = self.dash(rotated, ua="OwnerBrowser/1.0", ip="10.6.6.6", fp="1" * 64)
        self.assertEqual(alive.status_code, 200, alive.get_json())
        self.assertEqual(alive.get_json()["decision"], "ALLOW")
        time.sleep(0.4)
        second = self.dash(rotated, ua=UA_OTHER, ip=IP_OTHER, fp=FP_OTHER)
        self.assertEqual(second.status_code, 403, second.get_json())
        self.assertIn("Sign in again", second.get_json()["message"])
        owner_dead = self.dash(rotated, ua="OwnerBrowser/1.0", ip="10.6.6.6", fp="1" * 64)
        self.assertEqual(owner_dead.status_code, 403)
        self.assertIn("Sign in again", owner_dead.get_json()["message"])

        page = self.client.get(
            "/dashboard",
            headers={**self.auth_headers(token, ua="OwnerBrowser/1.0", ip="10.6.6.6", fp="1" * 64), "Accept": "text/html"},
        )
        # The original token is already dead, so this is the revoked page, not a 200 dashboard.
        self.assertIn("Sign in again", page.get_data(as_text=True))

    def test_post_confirm_polls_do_not_revoke_the_owner(self):
        token = self.login(ua="OwnerBrowser/1.0", ip="10.7.7.7", fp="2" * 64)
        time.sleep(0.4)
        self.dash(token, ua="OwnerBrowser/1.0", ip="10.7.7.7", fp="2" * 64)
        time.sleep(0.4)
        stolen = self.dash(token, ua=UA_OTHER, ip=IP_OTHER, fp=FP_OTHER)
        self.assertEqual(stolen.status_code, 403, stolen.get_json())
        time.sleep(0.4)
        owner = self.dash(token, ua="OwnerBrowser/1.0", ip="10.7.7.7", fp="2" * 64)
        code = owner.get_json()["owner_alert"]["demo_otp"]
        verified = self.client.post(
            "/api/step-up/verify",
            json={"otp": code},
            headers=self.auth_headers(token, ua="OwnerBrowser/1.0", ip="10.7.7.7", fp="2" * 64),
        )
        self.assertEqual(verified.status_code, 200, verified.get_json())
        rotated = verified.get_json()["token"]
        for _ in range(8):
            headers = self.auth_headers(rotated, ua="OwnerBrowser/1.0", ip="10.7.7.7", fp="2" * 64)
            headers["X-Aegis-Poll"] = "1"
            refresh = self.client.get("/api/dashboard", headers=headers)
            body = refresh.get_json()
            self.assertEqual(refresh.status_code, 200, body)
            self.assertEqual(body["decision"], "ALLOW")
            self.assertLess(body["risk_score"], 40)
            self.assertNotIn("elevated_rate", body.get("reasons") or [])

    def test_admin_polls_stay_allow(self):
        token = self.login("admin", "Admin@123", ua="AdminBrowser/9.0", ip="10.7.7.8", fp="3" * 64)
        for _ in range(8):
            headers = self.auth_headers(token, ua="AdminBrowser/9.0", ip="10.7.7.8", fp="3" * 64)
            headers["X-Aegis-Poll"] = "1"
            refresh = self.client.get("/api/admin/overview", headers=headers)
            body = refresh.get_json()
            self.assertEqual(refresh.status_code, 200, body)
            self.assertEqual(body["decision"], "ALLOW")
            self.assertLess(body["risk_score"], 40)
            self.assertNotIn("elevated_rate", body.get("reasons") or [])

    def test_cookie_without_device_secret_is_a_hijack(self):
        token = self.login(ua=UA, ip="10.7.7.9", fp=FP)
        access = self.client.get_cookie("access_token")
        self.assertIsNotNone(access)
        other = appmod.app.test_client()
        other.set_cookie("access_token", access.value)
        replay = other.get(
            "/api/dashboard",
            headers={
                "Accept": "application/json",
                "User-Agent": UA,
                "X-Forwarded-For": "10.7.7.9",
                "X-Device-Fingerprint": FP,
            },
        )
        body = replay.get_json()
        self.assertEqual(replay.status_code, 403, body)
        self.assertNotIn("demo_otp", body)
        self.assertIn("device_changed", body.get("reasons") or [])
        self.assertEqual(body["label"], appmod.risk_label(body["risk_score"]))
        time.sleep(0.4)
        owner = self.dash(token, ua=UA, ip="10.7.7.9", fp=FP)
        self.assertEqual(owner.status_code, 200, owner.get_json())
        self.assertIn("another device", owner.get_json()["owner_alert"]["message"])

    def test_step_up_page_shows_suspicious_label(self):
        token = self.login(ua="LabelBrowser/1.0", ip="10.7.7.10", fp="4" * 64)
        time.sleep(0.4)
        self.dash(token, ua="LabelBrowser/1.0", ip="10.7.7.10", fp="4" * 64)
        time.sleep(0.4)
        challenge = self.dash(token, ua=UA_OTHER, ip="10.7.7.10", fp="4" * 64)
        self.assertEqual(challenge.get_json()["decision"], "STEP_UP")
        headers = self.auth_headers(token, ua=UA_OTHER, ip="10.7.7.10", fp="4" * 64)
        headers["Accept"] = "text/html"
        page = self.client.get("/step-up", headers=headers)
        self.assertEqual(page.status_code, 200)
        self.assertIn("Suspicious", page.get_data(as_text=True))

    def test_second_simulate_hijack_includes_forced_relogin(self):
        token = self.login(ua="SimBrowser/1.0", ip="10.7.7.11", fp="5" * 64)
        headers = self.auth_headers(token, ua="SimBrowser/1.0", ip="10.7.7.11", fp="5" * 64)
        first = self.client.post("/api/demo/hijack", headers=headers)
        self.assertEqual(first.status_code, 200, first.get_json())
        second = self.client.post("/api/demo/hijack", headers=headers)
        body = second.get_json()
        self.assertEqual(second.status_code, 403, body)
        self.assertIn("forced_relogin", body.get("reasons") or [])


if __name__ == "__main__":
    unittest.main()
