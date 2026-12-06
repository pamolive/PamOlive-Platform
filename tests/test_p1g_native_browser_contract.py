"""Socket routing must leave only the exact synthetic PAM WSS path unmocked."""

from django.test import SimpleTestCase

from qualification.p1g_headless.native_browser_case import unexpected_socket_pattern


class NativeBrowserSocketContractTests(SimpleTestCase):
    def test_only_exact_synthetic_wss_destination_is_unrouted(self):
        path = "/ws/pam/00000000-0000-4000-8000-000000000001/"
        allowed = "wss://pam.example.test:8765" + path
        unexpected = unexpected_socket_pattern(8765)
        self.assertIsNone(unexpected.search(allowed))
        for url in (
            "ws://pam.example.test:8765" + path,
            "wss://pam.example.test:8766" + path,
            "wss://other.example.test:8765" + path,
            "wss://pam.example.test:8765" + path + "?ticket=old",
            "wss://pam.example.test:8765/ws/pam/not-a-uuid/",
            "wss://pam.example.test:8765" + path + "extra",
            "wss://127.0.0.1:8765" + path,
            "wss://pam.example.test@other.example.test:8765" + path,
        ):
            with self.subTest(url=url):
                self.assertIsNotNone(unexpected.search(url))
