import unittest
import sys
import json
import asyncio
from pathlib import Path
from unittest.mock import MagicMock, AsyncMock

backend_dir = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(backend_dir))

from app.database import init_db
from app.seed_data import seed_initial_data
from app.services.auth import init_auth_db
from app.services.event_broadcaster import broadcaster, broadcast_event, register_ws_manager
from app.services.simulator import simulator
from app.main import ws_manager

from app.services.auth import create_access_token
from app.main import app

class MockWebSocket:
    def __init__(self, client_id: str, should_fail: bool = False):
        self.client_id = client_id
        self.should_fail = should_fail
        self.messages_received = []

    async def send_text(self, text: str):
        if self.should_fail:
            raise ConnectionResetError("Client dropped connection")
        self.messages_received.append(text)

    def send_text_sync(self, text: str):
        if self.should_fail:
            raise ConnectionResetError("Client dropped connection")
        self.messages_received.append(text)

class TestWebSocketBroadcasting(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        init_db()
        init_auth_db()
        seed_initial_data()
        register_ws_manager(ws_manager)

    def test_01_broadcaster_registration(self):
        self.assertIsNotNone(broadcaster._ws_manager)
        self.assertEqual(broadcaster._ws_manager, ws_manager)

    def test_02_broadcast_event_records_in_history(self):
        test_event = {
            "id": "EVT-TEST-WS-001",
            "source_ip": "198.51.100.99",
            "service": "SSH",
            "severity": "high",
            "event_type": "Simulated WebSocket Broadcast Probe"
        }
        broadcast_event(test_event)
        self.assertTrue(any(e["id"] == "EVT-TEST-WS-001" for e in broadcaster._event_history))

    def test_03_multiple_clients_broadcasting(self):
        client1 = MockWebSocket("client-soc-1")
        client2 = MockWebSocket("client-soc-2")

        ws_manager.active_connections = [client1, client2]

        test_msg = {"type": "NEW_EVENT", "event": {"id": "EVT-BROADCAST-MULTI"}}
        ws_manager.broadcast_sync(test_msg)

        # Successful clients received the broadcast
        self.assertEqual(len(client1.messages_received), 1)
        self.assertEqual(len(client2.messages_received), 1)
        self.assertIn("EVT-BROADCAST-MULTI", client1.messages_received[0])
        self.assertIn("EVT-BROADCAST-MULTI", client2.messages_received[0])

        # Cleanup
        ws_manager.active_connections.clear()

    def test_04_simulator_broadcasts_only_after_commit(self):
        mock_client = MockWebSocket("client-sim-listener")
        ws_manager.active_connections = [mock_client]

        res = simulator.simulate_scenario("ssh_bruteforce")
        self.assertTrue(res["success"])
        self.assertGreaterEqual(res["events_generated"], 1)

        # Verify mock client received all 12 events
        self.assertEqual(len(mock_client.messages_received), res["events_generated"])
        for msg in mock_client.messages_received:
            data = json.loads(msg)
            self.assertEqual(data["type"], "NEW_EVENT")
            self.assertEqual(data["event"]["service"], "SSH")

        # Cleanup
        ws_manager.active_connections.clear()

    def test_05_websocket_endpoint_auth_enforcement(self):
        import os
        from app.main import validate_ws_token
        valid_token = create_access_token({"sub": "admin", "role": "admin"})

        # 1. Valid token succeeds
        is_valid, err = validate_ws_token(valid_token)
        self.assertTrue(is_valid)
        self.assertIsNone(err)

        # 2. Invalid/tampered token fails with error description
        is_valid, err = validate_ws_token("invalid.tampered.token")
        self.assertFalse(is_valid)
        self.assertIn("Invalid or expired", err)

        # 3. Missing token when WS auth is explicitly required fails
        os.environ["SENTINELX_REQUIRE_WS_AUTH"] = "true"
        try:
            is_valid, err = validate_ws_token(None)
            self.assertFalse(is_valid)
            self.assertIn("Authorization token required", err)
        finally:
            os.environ.pop("SENTINELX_REQUIRE_WS_AUTH", None)

if __name__ == "__main__":
    unittest.main()
