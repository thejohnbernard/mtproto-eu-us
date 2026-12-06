import base64
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from v2ray_collect_and_post import (  # noqa: E402
    ALLOWED,
    build_message,
    drop_reason,
    parse_link,
    rename_line,
    select_ten,
)

UUID = "11111111-2222-3333-4444-555555555555"


class SecurityTests(unittest.TestCase):
    def test_allowed_only_eu_us_ca(self):
        self.assertIn("US", ALLOWED)
        self.assertIn("CA", ALLOWED)
        self.assertIn("DE", ALLOWED)
        self.assertNotIn("MX", ALLOWED)
        self.assertNotIn("BR", ALLOWED)
        self.assertNotIn("JP", ALLOWED)

    def test_vless_plaintext_dropped(self):
        n = parse_link(f"vless://{UUID}@1.2.3.4:80?security=none&type=tcp#x")
        self.assertEqual(drop_reason(n), "plaintext")

    def test_vless_insecure_dropped(self):
        n = parse_link(f"vless://{UUID}@1.2.3.4:443?security=tls&allowInsecure=1#x")
        self.assertEqual(drop_reason(n), "insecure-tls")

    def test_vless_reality_kept(self):
        n = parse_link(f"vless://{UUID}@1.2.3.4:443?security=reality&pbk=abc&sid=01#x")
        self.assertIsNone(drop_reason(n))

    def test_ss_weak_dropped_aead_kept(self):
        weak = parse_link("ss://cmM0LW1kNTpwYXNz@1.2.3.4:8388#x")  # rc4-md5:pass
        self.assertEqual(drop_reason(weak), "weak-cipher")
        good = parse_link("ss://YWVzLTI1Ni1nY206cGFzcw==@1.2.3.4:8388#x")
        self.assertIsNone(drop_reason(good))

    def test_vmess_no_tls_dropped(self):
        raw = base64.b64encode(json.dumps(
            {"id": UUID, "add": "1.2.3.4", "port": "80", "tls": ""}).encode()).decode()
        self.assertEqual(drop_reason(parse_link(f"vmess://{raw}")), "plaintext")

    def test_trojan_insecure_dropped(self):
        n = parse_link("trojan://pass@1.2.3.4:443?allowInsecure=true#x")
        self.assertEqual(drop_reason(n), "insecure-tls")


class SelectMessageTests(unittest.TestCase):
    def _nodes(self):
        return [{"cc": "DE" if i % 2 else "US", "scheme": "vless",
                 "ping_ms": 50 + i, "link": f"vless://{UUID}@1.2.3.{i}:443#x"}
                for i in range(30)]

    def test_select_ten(self):
        self.assertEqual(len(select_ten(self._nodes(), 1)), 10)

    def test_message_copyable_and_persian(self):
        msg = build_message(select_ten(self._nodes(), 1), 30)
        self.assertIn("<code>vless://", msg)
        self.assertIn("@danhiil", msg)
        self.assertIn("پینگ", msg)

    def test_rename(self):
        link = rename_line("vless://u@1.2.3.4:443#old @somechannel", "DE", "5.6.7.8")
        self.assertNotIn("somechannel", link)
        self.assertIn("danhiil", link)


if __name__ == "__main__":
    unittest.main()
