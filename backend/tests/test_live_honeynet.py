import unittest
import json
from app.services.live_honeynet_service import LiveHoneynetService
from app.database import init_db, get_db_connection

class TestLiveHoneynet(unittest.TestCase):
    def setUp(self):
        init_db()
        self.sensor = LiveHoneynetService()

    def test_sensor_initial_state(self):
        status = self.sensor.get_status()
        self.assertFalse(status["is_running"])
        self.assertEqual(status["ports"]["ssh"], 2222)
        self.assertEqual(status["ports"]["http"], 8088)
        self.assertEqual(status["ports"]["ftp"], 2121)

    def test_inject_raw_probe_ssh(self):
        res = self.sensor.inject_raw_probe(
            protocol="SSH",
            raw_payload="id; uname -a; cat /etc/passwd",
            src_ip="198.51.100.91"
        )
        self.assertIn("response", res)
        self.assertTrue(res["ingestion"]["persisted"])
        self.assertEqual(res["event"]["mitre_technique"], "T1059.004")

        # Verify DB persistence
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM events WHERE session_id = ?", (res["event"]["session_id"],))
        row = cursor.fetchone()
        conn.close()
        self.assertIsNotNone(row)
        self.assertEqual(row["service"], "SSH")

    def test_inject_raw_probe_http(self):
        payload = "GET /admin/users.php?id=1' UNION SELECT username,password FROM users-- HTTP/1.1\r\nHost: target\r\n\r\n"
        res = self.sensor.inject_raw_probe(
            protocol="HTTP",
            raw_payload=payload,
            src_ip="198.51.100.92"
        )
        self.assertIn("Apache/2.4.52", res["response"])
        self.assertTrue(res["ingestion"]["persisted"])
        self.assertEqual(res["event"]["mitre_technique"], "T1190")

    def test_inject_raw_probe_ftp(self):
        res = self.sensor.inject_raw_probe(
            protocol="FTP",
            raw_payload="USER admin\r\nPASS Winter2026!\r\n",
            src_ip="198.51.100.93"
        )
        self.assertIn("530", res["response"])
        self.assertEqual(res["event"]["mitre_technique"], "T1110.001")

    def test_attacker_profile_accumulation(self):
        test_ip = "198.51.100.99"
        self.sensor.inject_raw_probe("SSH", "login admin:admin", src_ip=test_ip)
        self.sensor.inject_raw_probe("HTTP", "GET /admin/.env HTTP/1.1", src_ip=test_ip)

        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM attacker_profiles WHERE ip = ?", (test_ip,))
        profile = cursor.fetchone()
        conn.close()

        self.assertIsNotNone(profile)
        self.assertGreaterEqual(profile["session_count"], 2)
        self.assertGreaterEqual(profile["risk_score"], 40)

if __name__ == "__main__":
    unittest.main()
