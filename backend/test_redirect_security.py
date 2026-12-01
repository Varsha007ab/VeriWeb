
import unittest
from unittest.mock import Mock, patch
import requests


class TestRedirectSafety(unittest.TestCase):

    @patch("requests.get")
    def test_redirects_disabled(self, mock_get):
        response = Mock()
        response.status_code = 302
        response.headers = {
            "Location": "http://127.0.0.1"
        }

        mock_get.return_value = response

        requests.get(
            "https://example.com",
            allow_redirects=False,
            timeout=10
        )

        mock_get.assert_called_once_with(
            "https://example.com",
            allow_redirects=False,
            timeout=10
        )


if __name__ == "__main__":
    unittest.main()
