import unittest
from fastapi import HTTPException
from app.services.tarpit_service import tarpit_service
from app.services.simulator import simulator
from app.routers.tarpit import (
    get_tarpit_status,
    configure_tarpit,
    simulate_tarpit_trap,
    TarpitConfigRequest,
    TarpitTrapRequest
)

class TestTarpitAndCyberRange(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.analyst_user = {"username": "analyst", "role": "analyst", "full_name": "SOC Lead"}
        cls.viewer_user = {"username": "viewer", "role": "viewer", "full_name": "Auditor"}

    def test_01_tarpit_status(self):
        status = tarpit_service.get_status()
        self.assertTrue(status["is_enabled"])
        self.assertEqual(status["bind_port"], 22222)
        self.assertGreater(status["delay_ms"], 0)
        self.assertGreater(status["average_dwell_time_seconds"], 0)

    def test_02_tarpit_configuration(self):
        updated = tarpit_service.configure(delay_ms=4500, port=22223)
        self.assertEqual(updated["delay_ms"], 4500)
        self.assertEqual(updated["bind_port"], 22223)
        # Restore default
        tarpit_service.configure(delay_ms=3200, port=22222)

    def test_03_tarpit_simulated_engagement(self):
        res = tarpit_service.simulate_tarpit_engagement(client_ip="198.51.100.99", duration_sec=45.2)
        self.assertEqual(res["client_ip"], "198.51.100.99")
        self.assertEqual(res["dwell_time_seconds"], 45.2)
        self.assertGreater(res["bytes_throttled"], 0)

    def test_04_tarpit_api_endpoints(self):
        # GET status
        res = get_tarpit_status(current_user=self.viewer_user)
        self.assertTrue(res["success"])
        self.assertIn("tarpit", res)

        # POST configure with analyst
        req = TarpitConfigRequest(delay_ms=3500)
        res2 = configure_tarpit(req, current_user=self.analyst_user)
        self.assertTrue(res2["success"])
        self.assertEqual(res2["tarpit"]["delay_ms"], 3500)

        # Viewer forbidden from configuring
        with self.assertRaises(HTTPException) as ctx:
            configure_tarpit(req, current_user=self.viewer_user)
        self.assertEqual(ctx.exception.status_code, 403)

    def test_05_cyber_range_expanded_scenarios(self):
        # Scenario 1: ransomware_pre_encryption
        res1 = simulator.simulate_scenario("ransomware_pre_encryption")
        self.assertTrue(res1["success"])
        self.assertEqual(res1["events_generated"], 4)

        # Scenario 2: canary_token_tripwire
        res2 = simulator.simulate_scenario("canary_token_tripwire")
        self.assertTrue(res2["success"])
        self.assertEqual(res2["events_generated"], 3)

if __name__ == "__main__":
    unittest.main()
