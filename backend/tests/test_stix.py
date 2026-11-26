import unittest
import uuid
from fastapi import HTTPException
from app.services.stix_service import stix_service
from app.routers.stix import export_stix_threat_intel, import_stix_threat_intel, STIXImportPayload

class TestSTIXService(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.analyst_user = {"username": "analyst", "role": "analyst", "full_name": "SOC Lead"}
        cls.viewer_user = {"username": "viewer", "role": "viewer", "full_name": "Auditor"}

    def test_01_export_stix_bundle(self):
        bundle = stix_service.export_stix_bundle()
        self.assertEqual(bundle.get("type"), "bundle")
        self.assertTrue(bundle.get("id").startswith("bundle--"))
        self.assertIsInstance(bundle.get("objects"), list)

        obj_types = [o["type"] for o in bundle["objects"]]
        self.assertIn("identity", obj_types)
        self.assertIn("threat-actor", obj_types)
        self.assertIn("indicator", obj_types)
        self.assertIn("relationship", obj_types)

    def test_02_import_stix_bundle(self):
        test_ip = f"198.51.{uuid.uuid4().int % 200 + 10}.{uuid.uuid4().int % 250 + 1}"
        synthetic_bundle = {
            "type": "bundle",
            "id": f"bundle--{uuid.uuid4()}",
            "objects": [
                {
                    "type": "indicator",
                    "spec_version": "2.1",
                    "id": f"indicator--{uuid.uuid4()}",
                    "created": "2026-11-20T12:00:00.000Z",
                    "modified": "2026-11-20T12:00:00.000Z",
                    "name": f"Malicious External IP {test_ip}",
                    "pattern": f"[ipv4-addr:value = '{test_ip}']",
                    "pattern_type": "stix"
                },
                {
                    "type": "threat-actor",
                    "spec_version": "2.1",
                    "id": f"threat-actor--{uuid.uuid4()}",
                    "created": "2026-11-20T12:00:00.000Z",
                    "modified": "2026-11-20T12:00:00.000Z",
                    "name": "External Threat Group APT-Test"
                }
            ]
        }
        res = stix_service.import_stix_bundle(synthetic_bundle)
        self.assertTrue(res["success"])
        self.assertEqual(res["imported_indicators"], 1)
        self.assertEqual(res["imported_threat_actors"], 1)

    def test_03_stix_export_api(self):
        bundle = export_stix_threat_intel(current_user=self.analyst_user)
        self.assertEqual(bundle["type"], "bundle")
        self.assertTrue(len(bundle["objects"]) > 0)

    def test_04_stix_import_rbac(self):
        payload = STIXImportPayload(bundle={
            "type": "bundle",
            "id": f"bundle--{uuid.uuid4()}",
            "objects": []
        })
        # Viewer forbidden
        with self.assertRaises(HTTPException) as ctx:
            import_stix_threat_intel(payload, current_user=self.viewer_user)
        self.assertEqual(ctx.exception.status_code, 403)

        # Analyst allowed
        res = import_stix_threat_intel(payload, current_user=self.analyst_user)
        self.assertTrue(res["success"])

if __name__ == "__main__":
    unittest.main()
