
import unittest
from url_security import validate_public_url, UnsafeURLError


class TestURLSecurity(unittest.TestCase):

    def test_public_website(self):
        result = validate_public_url("https://example.com")
        self.assertEqual(result, "https://example.com")

    def test_loopback_address(self):
        with self.assertRaises(UnsafeURLError):
            validate_public_url("http://127.0.0.1")

    def test_private_address(self):
        with self.assertRaises(UnsafeURLError):
            validate_public_url("http://192.168.1.1")

    def test_unsupported_protocol(self):
        with self.assertRaises(UnsafeURLError):
            validate_public_url("file:///etc/passwd")

    def test_credentials_in_url(self):
        with self.assertRaises(UnsafeURLError):
            validate_public_url("https://user:pass@example.com")
    
    def test_private_privacy_policy_url(self):
        policy_url = "http://127.0.0.1/privacy"

        with self.assertRaises(UnsafeURLError):
            validate_public_url(policy_url)

if __name__ == "__main__":
    unittest.main()
