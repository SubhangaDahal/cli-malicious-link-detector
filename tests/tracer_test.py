import unittest
from unittest.mock import patch, MagicMock
import requests


# Assuming your class is in a file named tracer.py
from analyzers.tracer import URLTracer

class TestURLTracer(unittest.TestCase):

    def setUp(self):
        # Mocking the __init__ behavior since the snippet omitted it
        self.tracer = URLTracer("http://example.com")
        self.tracer.start_url = "http://example.com"
        self.tracer.headers = {"User-Agent": "TestAgent"}

    @patch('requests.get')
    def test_clean_url_no_redirects(self, mock_get):
        """Test a standard URL that does not redirect."""
        mock_response = MagicMock()
        mock_response.url = "http://example.com"
        mock_response.history = []
        mock_get.return_value = mock_response

        result = self.tracer.trace_redirects()

        self.assertFalse(result["is_shortened"])
        self.assertEqual(result["hop_count"], 0)
        self.assertEqual(result["final_url"], "http://example.com")
        self.assertIsNone(result["error"])

    @patch('requests.get')
    def test_known_shortener_redirect(self, mock_get):
        """Test redirection through a known shortener domain (bit.ly)."""
        self.tracer.start_url = "http://bit.ly/malicious"

        mock_hop = MagicMock()
        mock_hop.url = "http://bit.ly/malicious"
        mock_hop.status_code = 301

        mock_final = MagicMock()
        mock_final.url = "http://evil-phish.com/login"
        mock_final.history = [mock_hop]

        mock_get.return_value = mock_final

        result = self.tracer.trace_redirects()

        self.assertTrue(result["is_shortened"])
        self.assertEqual(result["hop_count"], 1)
        self.assertEqual(result["chain"][0]["domain"], "bit.ly")
        self.assertEqual(result["final_url"], "http://evil-phish.com/login")

    @patch('requests.get')
    def test_cross_domain_redirect(self, mock_get):
        """Test redirection where domains differ, but it's not a known shortener."""
        self.tracer.start_url = "http://legit-looking-site.com"

        mock_hop = MagicMock()
        mock_hop.url = "http://legit-looking-site.com"
        mock_hop.status_code = 302

        mock_final = MagicMock()
        mock_final.url = "http://totally-different-domain.xyz"
        mock_final.history = [mock_hop]

        mock_get.return_value = mock_final

        result = self.tracer.trace_redirects()

        # Should flag as True because the start and end netlocs do not match
        self.assertTrue(result["is_shortened"])
        self.assertEqual(result["final_url"], "http://totally-different-domain.xyz")

    @patch('requests.get')
    def test_network_exception_handling(self, mock_get):
        """Test that requests.RequestException is properly caught and logged."""
        mock_get.side_effect = requests.RequestException("Connection Refused")

        result = self.tracer.trace_redirects()

        self.assertIsNotNone(result["error"])
        self.assertIn("Network trace failed: Connection Refused", result["error"])
        self.assertFalse(result["is_shortened"])

    @patch('builtins.print')
    @patch.object(URLTracer, 'trace_redirects')
    def test_print_summary_shortened(self, mock_trace, mock_print):
        """Verify the CLI output format for a redirected link."""
        mock_trace.return_value = {
            "original_url": "http://t.co/123",
            "final_url": "http://bad-actor.com",
            "is_shortened": True,
            "hop_count": 1,
            "chain": [{"url": "http://t.co/123", "status": 301, "domain": "t.co"}],
            "error": None
        }

        self.tracer.print_summary()

        # Check that specific strings were printed
        mock_print.assert_any_call("\n[?] Input URL: http://t.co/123")
        mock_print.assert_any_call("[-] REDIRECT DETECTED (1 hops)")
        mock_print.assert_any_call("[!] FINAL DESTINATION: http://bad-actor.com")


if __name__ == '__main__':
    unittest.main()