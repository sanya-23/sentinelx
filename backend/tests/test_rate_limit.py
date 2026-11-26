import unittest
import time
from unittest.mock import MagicMock
from app.middleware.rate_limiter import InMemoryRateLimiter, get_client_ip

class TestRateLimiter(unittest.TestCase):
    def setUp(self):
        self.limiter = InMemoryRateLimiter()
        self.limiter.reset()

    def test_login_rate_limiting(self):
        ip = "192.168.1.100"
        path = "/api/auth/login"

        # Allowed up to 10 requests
        for i in range(10):
            is_limited, retry_after = self.limiter.is_rate_limited(ip, path)
            self.assertFalse(is_limited, f"Request {i+1} should not be rate limited")

        # 11th request should be blocked
        is_limited, retry_after = self.limiter.is_rate_limited(ip, path)
        self.assertTrue(is_limited, "Request 11 should be blocked by rate limiter")
        self.assertGreater(retry_after, 0)

        # Different IP should still be allowed
        other_ip = "192.168.1.101"
        is_limited, _ = self.limiter.is_rate_limited(other_ip, path)
        self.assertFalse(is_limited, "Different IP should not be blocked")

    def test_untracked_endpoint_not_limited(self):
        ip = "192.168.1.100"
        path = "/api/overview"

        for _ in range(50):
            is_limited, _ = self.limiter.is_rate_limited(ip, path)
            self.assertFalse(is_limited)

    def test_client_ip_proxy_spoofing_prevention(self):
        # Untrusted remote origin trying to spoof X-Forwarded-For
        untrusted_req = MagicMock()
        untrusted_req.client.host = "203.0.113.50"
        untrusted_req.headers = {"X-Forwarded-For": "10.0.0.1"}
        extracted_ip = get_client_ip(untrusted_req)
        self.assertEqual(extracted_ip, "203.0.113.50", "Must ignore X-Forwarded-For from untrusted remote origin")

        # Trusted proxy origin extracting forwarded client IP
        trusted_req = MagicMock()
        trusted_req.client.host = "127.0.0.1"
        trusted_req.headers = {"X-Forwarded-For": "198.51.100.22, 127.0.0.1"}
        extracted_ip = get_client_ip(trusted_req)
        self.assertEqual(extracted_ip, "198.51.100.22", "Must parse leftmost client IP behind trusted reverse proxy")

if __name__ == "__main__":
    unittest.main()
