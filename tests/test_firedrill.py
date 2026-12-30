import contextlib
import io
import os
import random
import sys
import tempfile
import unittest
from collections import defaultdict
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import firedrill as f  # noqa: E402

START = datetime(2026, 12, 30, 8, 0, tzinfo=timezone.utc)


def results(events):
    by = defaultdict(list)
    for e in events:
        by[e.src].append(e)
    res = {s: f.analyse(v) for s, v in by.items()}
    for srcs, why in f.relays(by):
        for s in srcs:
            res[s]["D9"] = why
    return res


class Drill(unittest.TestCase):
    def test_every_format_and_seed_catches_all_with_no_false_alarm(self):
        for seed in range(25):
            for name, fmt in f.FORMATS.items():
                with self.subTest(seed=seed, fmt=name):
                    evs = list(f.parse(fmt(e) for e in f.simulate(START, seed)))
                    self.assertNotIn(None, evs)
                    res = results(evs)
                    for k, v in f.DRILLS.items():
                        self.assertIn(k, res[v[0]])
                    self.assertEqual({s: h for s, h in res.items() if s.startswith("203.") and h}, {})

    def test_each_drill_needs_its_own_rule(self):
        res = results(f.simulate(START))
        self.assertEqual({k: sorted(res[v[0]]) for k, v in f.DRILLS.items()}, {k: [k] for k in f.DRILLS})

    def test_syslog_prefix(self):
        e = f.simulate(START)[0]
        for fmt in f.FORMATS.values():
            got = next(f.parse(["<134>Dec 30 08:00:00 firedrill firedrill: " + fmt(e)]))
            self.assertEqual((got.src, got.path, got.status, got.ua), (e.src, e.path, e.status, e.ua))

    def test_iis(self):
        got = list(f.parse(["#Fields: date time c-ip cs-method cs-uri-stem sc-status cs(User-Agent)",
                            "2026-12-30 08:00:00 198.51.100.1 GET /a 404 artex-audit/1.0"]))
        self.assertEqual(got[0].status, 404)
        self.assertIn("D1", f.analyse(got))

    def test_garbage_does_not_crash(self):
        self.assertEqual(list(f.parse(["???", '{"a":1}', "{bad}", "src=1.1.1.1 status=x path=/"])), [None] * 4)

    def test_random_login_failures_are_not_a_metronome(self):
        for seed in range(200):
            for coarse in (True, False):
                r, t, evs = random.Random(seed), START, []
                for _ in range(300):
                    t += timedelta(seconds=r.expovariate(1 / 1.5))
                    evs.append(f.Event(t.replace(microsecond=0) if coarse else t, "192.0.2.1", "POST", "/login", 401, "x"))
                self.assertNotIn("D5", f.analyse(evs))

    def test_terminal_escapes_are_removed(self):
        self.assertNotIn("\x1b", f.safe("a\x1b[31mb\n"))

    def test_many_ordinary_visitors_are_not_a_relay(self):
        evs = []
        for u in range(300):
            for i in range(6):
                evs.append(f.Event(START + timedelta(seconds=u + i * 20), "10.0.%d.%d" % (u // 250, u % 250), "GET",
                                   "/old/%d-%d" % (u, i), 404 if i < 3 else 200, f.CHROME))
        self.assertFalse(any("D9" in h for h in results(evs).values()))

    def test_report_escapes_log_content(self):
        evil = "artex<script>alert(1)</script>"
        page = f.report([(["1.1.1.1"], {"D1": evil}, [f.Event(START, "1.1.1.1", "GET", "/", 200, evil)])], 1, 1)
        self.assertNotIn("<script", page)

    def test_live_mode_finds_all_once(self):
        live, got = f.Live(), []
        for i, e in enumerate(f.simulate(START)):
            live.feed(e)
            if i % 20 == 0:
                got += live.sweep()
        got += live.sweep()
        self.assertEqual(sorted(k for _, k, _ in got), sorted(f.DRILLS))
        self.assertFalse([s for srcs, _, _ in got for s in srcs if s.startswith("203.")])

    def test_epoch_as_text(self):
        got = next(f.parse(['{"timestamp":"1798617600.250","src_ip":"192.0.2.1","path":"/","status":"200"}']))
        self.assertEqual(got.ts.year, 2026)

    def test_score(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            f.main(["score", "198.51.100.11", "203.0.113.50"])
        self.assertIn("Coverage 1/9    False alarms 1: 203.0.113.50", out.getvalue())

    def test_cli_round_trip(self):
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()) as out:
            p = os.path.join(d, "x.log")
            f.main(["generate", "-f", "f5", "-o", p])
            f.main(["check", "--drill", "--html", os.path.join(d, "r.html"), p])
        self.assertIn("Coverage 9/9    False alarms 0", out.getvalue())


if __name__ == "__main__":
    unittest.main()
