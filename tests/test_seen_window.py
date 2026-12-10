"""Seen must expire: a permanent seen list exhausted both pools and
posts shrank to a single proxy/config. Selection must still fill 10
without duplicates within a post or across consecutive posts."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import collect_and_post as mt
import v2ray_collect_and_post as v2

NOW = 1_800_000_000.0
DAY = 24 * 60 * 60


def proxy(i, country="DE"):
    return mt.Proxy(server=f"host{i}.example.com", port=443, secret=f"dd{i:032x}",
                    country=country, country_code=country, continent="EU",
                    ping_ms=50 + i, asn=f"AS{i}", ip=f"203.0.113.{i}")


def node(i, country="DE"):
    return {"type": "vless", "server": f"host{i}.example.com", "port": 443,
            "uuid": f"00000000-0000-4000-8000-{i:012d}", "name": "x",
            "link": f"vless://u{i}@host{i}.example.com:443#x",
            "line": f"vless://u{i}@host{i}.example.com:443#x",
            "country": country, "ping_ms": 50 + i, "ip": f"198.51.100.{i}"}


class PruneSeenTests(unittest.TestCase):
    def test_expires_after_24h_both_streams(self):
        for mod in (mt, v2):
            seen = {"old": NOW - DAY - 1, "edge": NOW - DAY + 60, "new": NOW}
            self.assertEqual(set(mod.prune_seen(seen, NOW)), {"edge", "new"})

    def test_legacy_list_is_expired_both_streams(self):
        for mod in (mt, v2):
            with tempfile.TemporaryDirectory() as tmp:
                path = os.path.join(tmp, "seen.json")
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump(["host1.example.com:443", "exit:203.0.113.1"], fh)
                old = mod.SEEN_FILE
                mod.SEEN_FILE = path
                try:
                    self.assertEqual(mod.load_seen(NOW), {})
                finally:
                    mod.SEEN_FILE = old

    def test_timestamped_round_trip_prunes(self):
        for mod in (mt, v2):
            with tempfile.TemporaryDirectory() as tmp:
                path = os.path.join(tmp, "seen.json")
                old = mod.SEEN_FILE
                mod.SEEN_FILE = path
                try:
                    mod.save_seen({"a": NOW, "b": NOW - DAY - 5}, NOW)
                    self.assertEqual(mod.load_seen(NOW), {"a": NOW})
                finally:
                    mod.SEEN_FILE = old


class MtprotoSelectTests(unittest.TestCase):
    def test_fills_ten_from_seen_pool_no_recent(self):
        passed = [proxy(i) for i in range(1, 16)]
        seen = {}
        for i, p in enumerate(passed):
            for key in mt.proxy_seen_keys(p):
                seen[key] = NOW - 3600 + i * 60
        recent = mt.proxy_seen_keys(passed[0]) | mt.proxy_seen_keys(passed[1])
        selected = mt.select_ten(passed, 1, seen, recent)
        self.assertEqual(len(selected), 10)
        self.assertEqual(len({p.ip for p in selected}), 10)
        self.assertTrue({p.ip for p in selected}.isdisjoint(
            {passed[0].ip, passed[1].ip}))

    def test_fresh_preferred_over_seen(self):
        passed = [proxy(i) for i in range(1, 21)]
        seen = {}
        for p in passed[:10]:
            for key in mt.proxy_seen_keys(p):
                seen[key] = NOW - 60
        selected = mt.select_ten(passed, 1, seen, set())
        self.assertEqual({p.ip for p in selected}, {p.ip for p in passed[10:]})


class V2raySelectTests(unittest.TestCase):
    def test_fills_ten_from_seen_pool_no_recent(self):
        passed = [node(i) for i in range(1, 16)]
        seen = {}
        for i, n in enumerate(passed):
            for key in v2.config_seen_keys(n):
                seen[key] = NOW - 3600 + i * 60
        recent = v2.config_seen_keys(passed[0]) | v2.config_seen_keys(passed[1])
        selected = v2.select_ten(passed, 1, seen, recent)
        self.assertEqual(len(selected), 10)
        self.assertEqual(len({n["ip"] for n in selected}), 10)
        self.assertTrue({n["ip"] for n in selected}.isdisjoint(
            {passed[0]["ip"], passed[1]["ip"]}))

    def test_candidates_reserve_oldest_seen_fallback(self):
        fresh = [node(i) for i in range(1, 101)]
        stale = [node(i) for i in range(101, 151)]
        seen = {}
        for i, n in enumerate(stale):
            for key in v2.config_seen_keys(n):
                seen[key] = NOW - 7200 + i * 60
        candidates = v2.select_candidates(fresh, stale, seen, 1, limit=40)
        self.assertEqual(len(candidates), 40)
        stale_ips = {n["ip"] for n in stale}
        self.assertEqual(sum(n["ip"] in stale_ips for n in candidates), 10)


if __name__ == "__main__":
    unittest.main()
