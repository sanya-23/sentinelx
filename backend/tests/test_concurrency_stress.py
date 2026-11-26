import unittest
import sys
import uuid
import threading
from pathlib import Path

backend_dir = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(backend_dir))

from app.database import init_db, get_db_connection
from app.services.deception_engine import deception_engine

class TestConcurrencyStress(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        init_db()

    def setUp(self):
        deception_engine.reset_sessions_for_testing()

    def test_01_pairwise_concurrent_isolation(self):
        """Tests that two concurrent sessions never overwrite each other's strategy."""
        sid1 = f"SES-PAIR-A-{uuid.uuid4().hex[:6]}"
        sid2 = f"SES-PAIR-B-{uuid.uuid4().hex[:6]}"
        
        barrier = threading.Barrier(2)
        results = {}

        def worker1():
            barrier.wait(timeout=5.0)
            res = deception_engine.adapt_strategy("tarpit_delay", "198.51.100.10", session_id=sid1)
            results["session1"] = deception_engine.get_session_state(sid1).current_strategy

        def worker2():
            barrier.wait(timeout=5.0)
            res = deception_engine.adapt_strategy("fake_vulnerability_injection", "203.0.113.20", session_id=sid2)
            results["session2"] = deception_engine.get_session_state(sid2).current_strategy

        t1 = threading.Thread(target=worker1)
        t2 = threading.Thread(target=worker2)
        t1.start()
        t2.start()
        t1.join(timeout=5.0)
        t2.join(timeout=5.0)

        self.assertEqual(results.get("session1"), "tarpit_delay")
        self.assertEqual(results.get("session2"), "fake_vulnerability_injection")

    def test_02_shared_nat_ip_session_isolation(self):
        """Tests that two distinct sessions sharing the exact same IP (NAT) retain separate strategies."""
        shared_ip = "198.51.100.99"
        sid_client1 = f"SES-NAT-USER-1-{uuid.uuid4().hex[:6]}"
        sid_client2 = f"SES-NAT-USER-2-{uuid.uuid4().hex[:6]}"

        barrier = threading.Barrier(2)
        results = {}

        def client1():
            barrier.wait(timeout=5.0)
            deception_engine.adapt_strategy("interactive_sandbox_reroute", shared_ip, session_id=sid_client1)
            results["client1"] = deception_engine.get_session_state(sid_client1).current_strategy

        def client2():
            barrier.wait(timeout=5.0)
            deception_engine.adapt_strategy("breadcrumb_decoy_drop", shared_ip, session_id=sid_client2)
            results["client2"] = deception_engine.get_session_state(sid_client2).current_strategy

        t1 = threading.Thread(target=client1)
        t2 = threading.Thread(target=client2)
        t1.start()
        t2.start()
        t1.join(timeout=5.0)
        t2.join(timeout=5.0)

        self.assertEqual(results.get("client1"), "interactive_sandbox_reroute")
        self.assertEqual(results.get("client2"), "breadcrumb_decoy_drop")

    def test_03_high_concurrency_seven_actors(self):
        """Tests 7 concurrent actor sessions with distinct strategies."""
        actors = [
            ("SES-ACTOR-1", "tarpit_delay"),
            ("SES-ACTOR-2", "fake_vulnerability_injection"),
            ("SES-ACTOR-3", "breadcrumb_decoy_drop"),
            ("SES-ACTOR-4", "interactive_sandbox_reroute"),
            ("SES-ACTOR-5", "silent_packet_blackhole"),
            ("SES-ACTOR-6", "transparent_pass"),
            ("SES-ACTOR-7", "tarpit_delay")
        ]
        barrier = threading.Barrier(len(actors))
        results = {}

        def actor_worker(sid, strat):
            barrier.wait(timeout=5.0)
            deception_engine.adapt_strategy(strat, "198.51.100.50", session_id=sid)
            results[sid] = deception_engine.get_session_state(sid).current_strategy

        threads = [threading.Thread(target=actor_worker, args=(sid, strat)) for sid, strat in actors]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5.0)

        for sid, expected_strat in actors:
            self.assertEqual(results.get(sid), expected_strat)

    def test_04_session_lifecycle_and_termination(self):
        """Tests session termination and stale session pruning without race conditions."""
        sid = f"SES-TERM-{uuid.uuid4().hex[:6]}"
        deception_engine.adapt_strategy("tarpit_delay", "198.51.100.77", session_id=sid)
        state = deception_engine.get_session_state(sid)
        self.assertEqual(state.execution_status, "deployed")

        ok = deception_engine.terminate_session(sid)
        self.assertTrue(ok)
        self.assertEqual(deception_engine.get_session_state(sid).execution_status, "terminated")

if __name__ == "__main__":
    unittest.main()
