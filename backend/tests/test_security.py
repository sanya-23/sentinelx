import unittest
import sys
from pathlib import Path
from fastapi import HTTPException

backend_dir = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(backend_dir))

from app.database import init_db
from app.seed_data import seed_initial_data
from app.services.auth import (
    init_auth_db,
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)
from app.routers.auth import login, LoginRequest
from app.routers.incidents import execute_containment
from app.routers.honeypots import control_honeypot
from app.schemas import ContainmentRequest, HoneypotControlRequest
from app.main import app
from fastapi.middleware.cors import CORSMiddleware

class TestSecurityAndAuth(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        init_db()
        init_auth_db()
        seed_initial_data()

    def test_01_password_hashing_and_verification(self):
        pwd = "SecureTestPassword2026!"
        h, salt = hash_password(pwd)
        self.assertTrue(verify_password(pwd, h, salt))
        self.assertFalse(verify_password("WrongPassword", h, salt))

    def test_02_jwt_creation_and_decoding(self):
        token = create_access_token({"sub": "testadmin", "role": "admin", "full_name": "Test Admin"})
        payload = decode_access_token(token)
        self.assertEqual(payload["sub"], "testadmin")
        self.assertEqual(payload["role"], "admin")
        self.assertIn("exp", payload)

    def test_03_login_successful_admin(self):
        req = LoginRequest(username="admin", password="SentinelX@Admin2026!")
        res = login(req)
        self.assertEqual(res["role"], "admin")
        self.assertTrue(len(res["access_token"]) > 20)

    def test_04_login_invalid_password(self):
        req = LoginRequest(username="admin", password="WrongPassword!")
        with self.assertRaises(HTTPException) as ctx:
            login(req)
        self.assertEqual(ctx.exception.status_code, 401)

    def test_05_login_invalid_username(self):
        req = LoginRequest(username="nonexistent_user", password="AnyPassword")
        with self.assertRaises(HTTPException) as ctx:
            login(req)
        self.assertEqual(ctx.exception.status_code, 401)

    def test_06_containment_unauthenticated_rejected(self):
        req = ContainmentRequest(action="isolate_ip", admin_approved=True)
        with self.assertRaises(HTTPException) as ctx:
            execute_containment("inc-2026-001", req, current_user=None)
        self.assertEqual(ctx.exception.status_code, 401)

    def test_07_containment_analyst_role_forbidden(self):
        analyst_user = {"username": "analyst", "role": "analyst", "full_name": "SOC Analyst"}
        req = ContainmentRequest(action="isolate_ip", admin_approved=True)
        with self.assertRaises(HTTPException) as ctx:
            execute_containment("inc-2026-001", req, current_user=analyst_user)
        self.assertEqual(ctx.exception.status_code, 403)
        self.assertIn("admin", ctx.exception.detail)

    def test_08_containment_viewer_role_forbidden(self):
        viewer_user = {"username": "viewer", "role": "viewer", "full_name": "Compliance Viewer"}
        req = ContainmentRequest(action="isolate_ip", admin_approved=True)
        with self.assertRaises(HTTPException) as ctx:
            execute_containment("inc-2026-001", req, current_user=viewer_user)
        self.assertEqual(ctx.exception.status_code, 403)

    def test_09_containment_admin_without_approval_flag_rejected(self):
        admin_user = {"username": "admin", "role": "admin", "full_name": "SecOps Director"}
        req = ContainmentRequest(action="isolate_ip", admin_approved=False)
        with self.assertRaises(HTTPException) as ctx:
            execute_containment("inc-2026-001", req, current_user=admin_user)
        self.assertEqual(ctx.exception.status_code, 403)

    def test_10_containment_authorized_admin_succeeds(self):
        admin_user = {"username": "admin", "role": "admin", "full_name": "SecOps Director"}
        req = ContainmentRequest(action="isolate_ip", admin_approved=True)
        res = execute_containment("inc-2026-001", req, current_user=admin_user)
        self.assertTrue(res["success"])
        self.assertEqual(res["status"], "contained")

    def test_11_honeypot_control_rbac(self):
        viewer = {"username": "viewer", "role": "viewer"}
        analyst = {"username": "analyst", "role": "analyst"}
        req = HoneypotControlRequest(action="restart")

        # Viewer rejected with 403
        with self.assertRaises(HTTPException) as ctx:
            control_honeypot("hp-cowrie-ssh", req, current_user=viewer)
        self.assertEqual(ctx.exception.status_code, 403)

        # Analyst permitted
        res = control_honeypot("hp-cowrie-ssh", req, current_user=analyst)
        self.assertTrue(res["success"])

    def test_12_cors_hardening_verification(self):
        cors_middlewares = [m for m in app.user_middleware if m.cls == CORSMiddleware]
        self.assertEqual(len(cors_middlewares), 1)
        cors_kwargs = cors_middlewares[0].kwargs
        self.assertNotIn("*", cors_kwargs["allow_origins"])
        self.assertIn("http://localhost:8000", cors_kwargs["allow_origins"])
        self.assertIn("http://127.0.0.1:8000", cors_kwargs["allow_origins"])

if __name__ == "__main__":
    unittest.main()
