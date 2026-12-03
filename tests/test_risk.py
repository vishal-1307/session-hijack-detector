import unittest

import risk_engine


class RiskPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        risk_engine.load()

    def score(self, **overrides):
        params = dict(
            ip_match=True,
            ua_match=True,
            fp_match=True,
            gap_seconds=2.0,
            burst_run=0,
            recent_count=2,
            is_first=False,
        )
        params.update(overrides)
        return risk_engine.score_request(**params)

    def test_first_request_is_not_a_burst(self):
        result = self.score(is_first=True, gap_seconds=0.01, burst_run=8, recent_count=12)
        self.assertEqual(result.decision, "ALLOW")
        self.assertLess(result.score, 40)
        self.assertIsNone(result.gap_ms)
        self.assertNotIn("short_interval", result.reasons)

    def test_normal_gap_stays_allow(self):
        result = self.score(gap_seconds=1.5, recent_count=3)
        self.assertEqual(result.decision, "ALLOW")
        self.assertLessEqual(result.score, 39)

    def test_single_fast_click_stays_allow(self):
        result = self.score(gap_seconds=0.05, burst_run=1, recent_count=2)
        self.assertEqual(result.decision, "ALLOW")
        self.assertLessEqual(result.score, 39)

    def test_user_agent_only_is_step_up(self):
        result = self.score(ua_match=False)
        self.assertEqual(result.decision, "STEP_UP")
        self.assertGreaterEqual(result.score, 40)
        self.assertLessEqual(result.score, 74)
        self.assertIn("ua_changed", result.reasons)

    def test_triple_mismatch_revokes(self):
        result = self.score(ip_match=False, ua_match=False, fp_match=False)
        self.assertEqual(result.decision, "REVOKE")
        self.assertGreaterEqual(result.score, 75)
        self.assertEqual(result.score, 100)

    def test_one_second_gaps_revoke_on_rate(self):
        result = self.score(gap_seconds=1.2, burst_run=0, recent_count=8)
        self.assertEqual(result.decision, "REVOKE")
        self.assertGreaterEqual(result.score, 75)
        self.assertIn("request_rate", result.reasons)

    def test_elevated_rate_steps_up_without_a_fast_gap(self):
        result = self.score(gap_seconds=1.5, burst_run=0, recent_count=6)
        self.assertEqual(result.decision, "STEP_UP")
        self.assertIn("elevated_rate", result.reasons)

    def test_admin_poll_cadence_stays_allow(self):
        result = self.score(gap_seconds=5.0, burst_run=0, recent_count=4)
        self.assertEqual(result.decision, "ALLOW")
        self.assertLessEqual(result.score, 39)

    def test_burst_progression(self):
        early = self.score(gap_seconds=0.02, burst_run=5, recent_count=5)
        late = self.score(gap_seconds=0.02, burst_run=12, recent_count=14)
        self.assertEqual(early.decision, "STEP_UP")
        self.assertEqual(late.decision, "REVOKE")
        self.assertGreaterEqual(late.score, 75)

    def test_decision_follows_score_bands(self):
        self.assertEqual(risk_engine.decision_for(0), "ALLOW")
        self.assertEqual(risk_engine.decision_for(39), "ALLOW")
        self.assertEqual(risk_engine.decision_for(40), "STEP_UP")
        self.assertEqual(risk_engine.decision_for(74), "STEP_UP")
        self.assertEqual(risk_engine.decision_for(75), "REVOKE")
        self.assertEqual(risk_engine.decision_for(100), "REVOKE")
        for gap in (0.05, 1.5, 8.0):
            result = self.score(gap_seconds=gap, recent_count=2, burst_run=0)
            self.assertEqual(result.decision, risk_engine.decision_for(result.score))

    def test_missing_fingerprint_is_a_small_penalty(self):
        result = self.score(fp_match=None)
        self.assertEqual(result.decision, "ALLOW")
        self.assertIn("fingerprint_missing", result.reasons)


if __name__ == "__main__":
    unittest.main()
