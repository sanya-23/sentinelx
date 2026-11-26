import unittest
from unittest.mock import MagicMock
from fastapi import HTTPException
from app.database import get_db_connection, init_db
from app.services.canary_service import canary_service
from app.routers.canary import (
    list_canary_tokens,
    create_canary_token,
    list_canary_alerts,
    trigger_canary_beacon,
    test_canary_tripwire,
    CanaryCreateRequest,
    CanaryTestTriggerRequest
)

class TestCanaryTokens(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        init_db()
        canary_service.init_default_tokens()
        cls.admin_user = {"username": "admin", "role": "admin", "full_name": "SecOps Director"}
        cls.analyst_user = {"username": "analyst", "role": "analyst", "full_name": "SOC Lead"}
        cls.viewer_user = {"username": "viewer", "role": "viewer", "full_name": "Auditor"}

    def test_01_default_tokens_seeded(self):
        tokens = canary_service.get_tokens()
        self.assertGreaterEqual(len(tokens), 3)
        types = [t["token_type"] for t in tokens]
        self.assertIn("aws_key", types)
        self.assertIn("db_credential", types)
        self.assertIn("web_beacon", types)

    def test_02_create_canary_token(self):
        req = CanaryCreateRequest(
            name="Test Kubeconfig Decoy",
            token_type="decoy_file",
            location="/root/.kube/config",
            description="Canary token placed in root directory"
        )
        res = create_canary_token(req, current_user=self.analyst_user)
        self.assertTrue(res["success"])
        new_token = res["token"]
        self.assertIsNotNone(new_token["id"])
        self.assertEqual(new_token["token_type"], "decoy_file")
        self.assertEqual(new_token["trigger_count"], 0)

        # Verify in DB
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM canary_tokens WHERE id = ?", (new_token["id"],))
        row = cursor.fetchone()
        conn.close()
        self.assertIsNotNone(row)
        self.assertEqual(row["name"], "Test Kubeconfig Decoy")

    def test_03_trigger_canary_beacon(self):
        # Trigger an existing token
        res = canary_service.trigger_beacon(
            token_identifier="CANARY-AWS-PROD-01",
            client_ip="198.51.100.99",
            user_agent="Boto3/1.26.15 Python/3.11",
            headers={"X-Test-Probe": "True"}
        )
        self.assertEqual(res["status"], "tripped")
        self.assertEqual(res["severity"], "CRITICAL")
        self.assertEqual(res["token_name"], "Production AWS Root Decoy Key")

        # Verify alert recorded in canary_alerts
        alerts = canary_service.get_alerts(limit=5)
        self.assertTrue(any(a["token_id"] == "CANARY-AWS-PROD-01" for a in alerts))

        # Verify event inserted into main events table
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM events WHERE targeted_honeypot = 'Sentinel Canary Tripwire' ORDER BY timestamp DESC LIMIT 1")
        evt = cursor.fetchone()
        conn.close()
        self.assertIsNotNone(evt)
        self.assertEqual(evt["severity"], "critical")
        self.assertEqual(evt["mitre_technique"], "T1078")

    def test_04_beacon_http_endpoint(self):
        # Mock Starlette Request
        mock_req = MagicMock()
        mock_req.client.host = "198.51.100.123"
        mock_req.headers = {"user-agent": "CuriousAttacker/1.0", "x-forwarded-for": "198.51.100.123"}

        resp = trigger_canary_beacon("CANARY-WEB-BEACON-03", mock_req)
        self.assertEqual(resp.media_type, "image/gif")
        self.assertTrue(resp.body.startswith(b"GIF89a"))

    def test_05_canary_tokens_rbac(self):
        req = CanaryCreateRequest(name="Illegal Decoy", token_type="aws_key", location="/tmp/.env")
        # Viewer role forbidden
        with self.assertRaises(HTTPException) as ctx:
            create_canary_token(req, current_user=self.viewer_user)
        self.assertEqual(ctx.exception.status_code, 403)

        # Unauthenticated forbidden
        with self.assertRaises(HTTPException) as ctx:
            create_canary_token(req, current_user=None)
        self.assertEqual(ctx.exception.status_code, 401)

        # Analyst role allowed
        res = create_canary_token(req, current_user=self.analyst_user)
        self.assertTrue(res["success"])

if __name__ == "__main__":
    unittest.main()
