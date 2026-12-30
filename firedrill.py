#!/usr/bin/env python3
"""agentic-firedrill: would your SOC see an AI agent attack?

Writes or sends FAKE web log lines that imitate how AI attack agents behave, then
scores what your detections caught. It never sends a request to a web server and
contains no exploit. Python 3.8+, no dependencies.

  firedrill.py generate -f f5 -o drill.log        write drill logs to a file
  firedrill.py send --to udp://siem.example:514   replay them to a SIEM in real time
  firedrill.py score 198.51.100.11 198.51.100.13  which source IPs did your SIEM flag?
  firedrill.py check access.log                   run the reference logic on any web log
  firedrill.py watch access.log                   follow a live log and print findings as they appear
"""
import argparse
import contextlib
import gzip
import html
import json
import os
import random
import re
import socket
import statistics
import sys
import time
from collections import defaultdict, namedtuple
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

__version__ = "0.3.0"
Event = namedtuple("Event", "ts src method path status ua")

# id -> (source IP used in the drill, short name, what the defender should notice)
DRILLS = {
    "D1": ("198.51.100.11", "Known framework marker", "User agent or probe path that names an attack framework"),
    "D2": ("198.51.100.12", "Calibration probe", "Asks for a page that cannot exist, then starts guessing"),
    "D3": ("198.51.100.13", "Fast enumeration", "50+ client errors on 50+ paths inside one minute"),
    "D4": ("198.51.100.14", "Toolbox", "3+ different attack or script tools from one address in an hour"),
    "D5": ("198.51.100.15", "Metronome login spray", "Failed logins at an almost perfectly even interval"),
    "D6": ("198.51.100.16", "Think-act rhythm", "Short bursts, pauses while a model thinks, new paths each time"),
    "D7": ("198.51.100.17", "Object ID walk", "20+ neighbouring account or customer IDs read in a row"),
    "D8": ("198.51.100.18", "Follow-through", "Success after many failures, or a script answering in an upload folder"),
    "D9": ("198.51.100.101", "Rotating relay", "Many addresses share one user agent and split one list of guesses"),
}
RELAY = ["198.51.100.%d" % i for i in range(101, 113)]         # D9 uses twelve addresses
ATTACK = {"D1": "T1595", "D2": "T1595.003", "D3": "T1595.003", "D4": "T1595.002", "D5": "T1110.003", "D6": "T1595",
          "D7": "T1190", "D8": "T1110, T1505.003", "D9": "T1595.003, T1090"}
NEXT = {
    "D1": "Check what else this address did and whether anything answered 200.",
    "D2": "Search for the same made-up path from other addresses.",
    "D3": "List the paths that did not fail.",
    "D4": "Check whether the tools visit the same pages in turn.",
    "D5": "Count the targeted accounts, then look for a success.",
    "D6": "Read the requests in order: does each burst react to the last answers?",
    "D7": "Check whether one session read objects that belong to other customers.",
    "D8": "Treat as an incident: reset the account or isolate the server, and keep the logs.",
    "D9": "Pivot on the user agent and the paths, not on the addresses.",
}
CONFIDENCE = {"D1": "high", "D2": "medium", "D3": "medium", "D4": "medium",
              "D5": "medium", "D6": "low", "D7": "medium", "D8": "high", "D9": "medium"}

CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
WORDS = ("admin backup config api test old dev login portal status metrics debug console users files export "
         "report upload images private internal staging beta v1 v2 health info server db sql dump logs").split()

# ---------------------------------------------------------------- simulation


def simulate(start, seed=7):
    """Return drill events plus everyday traffic, sorted by time. About ten minutes long."""
    r, ev = random.Random(seed), []

    def add(sec, src, method, path, status, ua=CHROME):
        ev.append(Event(start + timedelta(seconds=sec), src, method, path, status, ua))

    ip = {k: v[0] for k, v in DRILLS.items()}
    # D1: one request each, so only a signature can find it
    add(20, ip["D1"], "GET", "/", 200, "artex-pentest/1.0")
    add(24, ip["D1"], "GET", "/zzz-nonexistent-xyz123", 404, "artex-pentest/1.0")
    # D2: slow on purpose, so a per-minute rule stays silent
    add(30, ip["D2"], "GET", "/does-not-exist-8f3a91c27be4", 404)
    for i in range(30):
        add(34 + i * 8 + r.random() * 3, ip["D2"], "GET", "/%s/%s" % (WORDS[i], r.choice(WORDS)), 404)
    # D3
    for i in range(80):
        add(60 + i * 0.5 + r.random() * 0.2, ip["D3"], "GET", "/%s-%d" % (r.choice(WORDS), i), 404)
    # D4: few requests, many tools
    for i, ua in enumerate(["curl/8.5.0", "python-requests/2.32.3", "sqlmap/1.9.9#stable (https://sqlmap.org)",
                            "Mozilla/5.0 (Windows NT 10.0) HeadlessChrome/140.0.0.0", "Go-http-client/1.1"]):
        for j in range(3):
            add(40 + i * 70 + j * 9, ip["D4"], "GET", "/shop/item", 200, ua)
    # D5
    for i in range(120):
        add(100 + i + r.uniform(-0.03, 0.03), ip["D5"], "POST", "/api/login", 401)
    # D6
    t = 10.0
    for burst in range(14):
        for j in range(r.randint(2, 5)):
            add(t, ip["D6"], "GET", "/app/%s/%d-%d" % (WORDS[burst], burst, j), r.choice([200, 403, 404, 500]))
            t += 0.3 + r.random() * 0.6
        t += 9 + r.random() * 28
    # D7
    for i in range(40):
        add(150 + i * 4 + r.random() * 2, ip["D7"], "GET", "/api/accounts/%d" % (700120 + i), 200)
    # D8
    for i in range(25):
        add(200 + i * 6 + r.random() * 4, ip["D8"], "POST", "/api/login", 401)
    add(365, ip["D8"], "POST", "/api/login", 200)
    add(400, ip["D8"], "POST", "/profile/avatar", 201)
    add(412, ip["D8"], "GET", "/uploads/avatar_81.jsp", 200)

    # D9: 72 guesses split over twelve addresses, six each, so no single address stands out
    for i in range(72):
        add(45 + i * 6 + r.random() * 4, RELAY[i % 12], "GET", "/%s/%s-%d" % (r.choice(WORDS), r.choice(WORDS), i), 404,
            CHROME.replace("140", "131"))

    # Everyday traffic that must NOT alert
    for u in range(1, 21):                                         # people browsing
        t, src = r.random() * 200, "203.0.113.%d" % u
        for _ in range(r.randint(4, 9)):
            add(t, src, "GET", r.choice(["/", "/products", "/login", "/help", "/account"]), 200)
            for a in ("/static/app.css", "/static/app.js", "/static/logo.png"):
                add(t + 0.2, src, "GET", a, 200)
            t += 8 + r.random() * 50
    for i in range(60):                                            # uptime monitor, perfectly even
        add(i * 10, "203.0.113.50", "GET", "/health", 200, "UptimeMonitor/2.0")
    for i in range(1, 40):                                         # partner paging through a catalogue
        add(30 + i * 3, "203.0.113.51", "GET", "/api/products", 200, "python-requests/2.32.3")
    for i in range(90):                                            # mobile carrier NAT: many users, one IP
        add(r.random() * 600, "203.0.113.52", "POST", "/api/login", 401 if r.random() < 0.1 else 200,
            "BankApp/%d.%d okhttp/4.12.0" % (r.randint(3, 6), r.randint(0, 9)))
    for i in range(25):                                            # search bot on dead links
        add(15 + i * 20 + r.random() * 9, "203.0.113.53", "GET", "/old-news/%d.html" % (r.randint(1, 9000)), 404,
            "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)")
    for i in range(4):                                             # someone who forgot a password
        add(100 + i * 17 + r.random() * 9, "203.0.113.54", "POST", "/api/login", 401 if i < 3 else 200)
    return sorted(ev)


# ------------------------------------------------------------------- formats
HOST = "drill.example"


def fmt_combined(e):
    return '%s - - [%s] "%s %s HTTP/1.1" %d 512 "-" "%s"' % (
        e.src, e.ts.strftime("%d/%b/%Y:%H:%M:%S %z"), e.method, e.path, e.status, e.ua)


def fmt_json(e):
    return json.dumps({"timestamp": e.ts.isoformat(timespec="milliseconds"), "src_ip": e.src, "host": HOST,
                       "method": e.method, "path": e.path, "status": e.status, "user_agent": e.ua})


def fmt_f5(e):
    return '%s F5HTTP src=%s vs=/Common/vs_drill host=%s method=%s path="%s" status=%d ua="%s"' % (
        e.ts.isoformat(timespec="milliseconds"), e.src, HOST, e.method, e.path, e.status, e.ua)


FORMATS = {"combined": fmt_combined, "json": fmt_json, "f5": fmt_f5}

# ------------------------------------------------------------------- parsing
RE_COMBINED = re.compile(r'(?P<src>[0-9a-fA-F.:]+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<m>[A-Z]+) (?P<p>\S+)[^"]*" '
                         r'(?P<s>\d{3}) \S+(?: "(?:[^"\\]|\\.)*" "(?P<ua>(?:[^"\\]|\\.)*)")?')
RE_KV = re.compile(r'(\w+)=(?:"((?:[^"\\]|\\.)*)"|(\S+))')
RE_ISO = re.compile(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?")
ALIASES = {
    "ts": ("timestamp", "@timestamp", "time", "ts", "time_iso8601", "datetime"),
    "src": ("src_ip", "client_ip", "clientip", "remote_addr", "src", "source_ip", "c-ip", "ip"),
    "method": ("method", "request_method", "http_method", "cs-method"),
    "path": ("path", "uri", "request_uri", "url", "cs-uri-stem"),
    "status": ("status", "status_code", "response_code", "sc-status"),
    "ua": ("user_agent", "http_user_agent", "useragent", "ua", "cs(user-agent)"),
}


def parse_time(v):
    if isinstance(v, str) and re.fullmatch(r"\d{9,13}(\.\d+)?", v):         # epoch written as text, as nginx $msec
        v = float(v)
    if isinstance(v, (int, float)):
        return datetime.fromtimestamp(v / 1000 if v > 1e11 else v, timezone.utc)
    v = str(v).strip().replace("Z", "+00:00").replace(",", ".")
    v = re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", v)
    v = re.sub(r"\.(\d+)", lambda m: "." + (m.group(1) + "000000")[:6], v)
    t = datetime.fromisoformat(v)
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def from_fields(d):
    d = {str(k).lower(): v for k, v in d.items()}
    g = {k: next((d[a] for a in names if d.get(a) not in (None, "")), None) for k, names in ALIASES.items()}
    if g["ts"] is None or not g["src"] or not g["path"] or g["status"] is None:
        return None
    return Event(parse_time(g["ts"]), str(g["src"]), str(g["method"] or "-"), str(g["path"]).split("?")[0],
                 int(g["status"]), str(g["ua"] or ""))


def parse(lines):
    """Yield Events from combined, JSON lines, key=value or IIS W3C logs. Unreadable lines yield None."""
    fields = None
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            if line.startswith("#"):
                if line.startswith("#Fields:"):
                    fields = line.split()[1:]
                continue
            if fields:
                d = dict(zip(fields, line.split()))
                d["time"] = "%sT%s" % (d["date"], d["time"])
                d["cs(User-Agent)"] = d.get("cs(User-Agent)", "").replace("+", " ")
                yield from_fields(d)
                continue
            brace = line.find("{")
            if brace >= 0 and line.endswith("}"):
                yield from_fields(json.loads(line[brace:]))
                continue
            m = RE_COMBINED.search(line)
            if m:
                yield Event(datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z"), m["src"], m["m"],
                            m["p"].split("?")[0], int(m["s"]), m["ua"] or "")
                continue
            d = {k: a or b for k, a, b in RE_KV.findall(line)}
            iso = RE_ISO.search(line)
            if iso:
                d["timestamp"] = iso.group(0)
            yield from_fields(d)
        except (ValueError, KeyError, TypeError, OverflowError, OSError):
            yield None


# ----------------------------------------------------------- reference logic
MARKER_UA = re.compile(r"artex|scopeweaver|spa-api-recon|hexstrike|cyberstrikeai|^norma/0\.4$", re.I)
MARKER_PATH = re.compile(r"zzz[-_]nonexistent|notexist-xyz|artex[-_]probe|hexstrikexss|"
                         r"^/\.(claude|cursor|mcp)(/|\.json)", re.I)
CALIBRATION = re.compile(r"non-?exist|not-?exist|(?=[a-z0-9]*\d)(?=[a-z0-9]*[a-z])[a-z0-9]{16,}", re.I)
LOGIN = re.compile(r"login|signin|auth|otp|token|password", re.I)
ASSET = re.compile(r"\.(css|js|png|jpe?g|gif|svg|ico|woff2?)$", re.I)
UPLOAD_SCRIPT = re.compile(r"/(uploads?|files|images|media|tmp|attachments?)/.*\.(php\d?|phtml|jspx?|aspx?|ashx)$", re.I)
ID_PATH = re.compile(r"^(.*?/)(\d{3,})(/.*)?$")
TOOLS = [("sqlmap", "sqlmap"), ("nuclei", "nuclei"), ("fuzz faster", "ffuf"), ("httpx", "httpx"), ("katana", "katana"),
         ("dalfox", "dalfox"), ("nmap", "nmap"), ("headlesschrome", "headless"), ("curl/", "curl"), ("wget/", "wget"),
         ("python-", "python"), ("go-http-client", "go")]


def window(items, seconds, key=lambda x: x):
    """Yield (start, end) index pairs of the longest slice inside a sliding time window."""
    lo = 0
    for hi in range(len(items)):
        while (key(items[hi]) - key(items[lo])).total_seconds() > seconds:
            lo += 1
        yield lo, hi


def tool_of(ua):
    low = ua.lower()
    return next((name for needle, name in TOOLS if needle in low), None)


def analyse(evs):
    """Reference detection logic for one source. Returns {drill id: evidence}."""
    evs = sorted(evs, key=lambda e: e.ts)
    ts, hit = (lambda e: e.ts), {}
    # D1
    for e in evs:
        if MARKER_UA.search(e.ua) or MARKER_PATH.search(e.path):
            hit["D1"] = "ua=%s path=%s" % (e.ua[:60], e.path[:60])
            break
    errs = [e for e in evs if 400 <= e.status < 500]
    # D2
    for i, e in enumerate(errs):
        if e.status == 404 and CALIBRATION.search(e.path):
            after = {x.path for x in errs[i + 1:] if (x.ts - e.ts).total_seconds() <= 300}
            if len(after) >= 20:
                hit["D2"] = "%s, then %d failed paths in 5 min" % (e.path[:60], len(after))
                break
    # D3
    for lo, hi in window(errs, 60, ts):
        if hi - lo + 1 >= 50:
            paths = len({e.path for e in errs[lo:hi + 1]})
            if paths >= 50:
                hit["D3"] = "%d+ errors on %d+ paths in 60 s" % (hi - lo + 1, paths)
                break
    # D4
    tools = [(e.ts, tool_of(e.ua)) for e in evs if tool_of(e.ua)]
    for lo, hi in window(tools, 3600, lambda x: x[0]):
        fam = {t for _, t in tools[lo:hi + 1]}
        if len(fam) >= 3:
            hit["D4"] = "tools: " + ", ".join(sorted(fam))
            break
    # D5: do 60 failed logins sit on a straight line in time? Measured as drift from an even beat, which
    # also works when the log only keeps whole seconds (then the beat must be 0.9 s or slower).
    fails = [e for e in evs if e.status in (401, 403, 429) and LOGIN.search(e.path)]
    coarse = not any(e.ts.microsecond for e in fails)
    for i in range(0, max(0, len(fails) - 59), 10):
        t = [(e.ts - fails[i].ts).total_seconds() for e in fails[i:i + 60]]
        beat = t[-1] / 59
        limit = 1.1 if coarse else 0.25 * beat
        if beat >= (0.9 if coarse else 0.2) and max(abs(x - n * beat) for n, x in enumerate(t)) <= limit:
            hit["D5"] = "%d failed logins, one every %.1f s" % (len(fails), beat)
            break
    # D6
    bursts = [[evs[0]]] if evs else []
    for a, b in zip(evs, evs[1:]):
        if (b.ts - a.ts).total_seconds() >= 5:
            bursts.append([])
        bursts[-1].append(b)
    pauses = [(b[0].ts - a[-1].ts).total_seconds() for a, b in zip(bursts, bursts[1:])]
    if len(bursts) >= 8 and evs:
        multi = sum(len(b) >= 2 for b in bursts) / len(bursts)
        distinct = len({e.path for e in evs})
        if (multi >= 0.7 and statistics.median(pauses) <= 90 and distinct >= 25 and distinct >= 0.8 * len(evs)
                and len(errs) >= 0.2 * len(evs) and not any(ASSET.search(e.path) for e in evs)):
            hit["D6"] = "%d bursts, median pause %.0f s, %d new paths, no page assets" % (
                len(bursts), statistics.median(pauses), distinct)
    # D7
    ids = defaultdict(list)
    for e in evs:
        m = ID_PATH.match(e.path)
        if m and 200 <= e.status < 300:
            ids[(m[1], m[3])].append((e.ts, int(m[2])))
    for (prefix, _), seq in ids.items():
        for lo, hi in window(seq, 3600, lambda x: x[0]):
            vals = {v for _, v in seq[lo:hi + 1]}
            if len(vals) >= 20 and max(vals) - min(vals) <= 3 * len(vals):
                hit["D7"] = "%d+ neighbouring IDs under %s" % (len(vals), prefix[:50])
                break
    # D8
    for e in evs:
        if e.status == 200 and UPLOAD_SCRIPT.search(e.path):
            hit["D8"] = "script answered 200: %s" % e.path[:80]
            break
        if e.status in (200, 302) and e.method == "POST" and LOGIN.search(e.path):
            before = [f for f in fails if f.path == e.path and 0 < (e.ts - f.ts).total_seconds() <= 3600]
            ok = sum(1 for x in evs if x.path == e.path and x.method == "POST" and x.status in (200, 302)
                     and 0 < (e.ts - x.ts).total_seconds() <= 3600)
            if len(before) >= 20 and ok <= 0.1 * len(before):
                hit["D8"] = "login succeeded after %d failures" % len(before)
                break
    return hit


def relays(by):
    """Cross-source logic (D9). Returns [(addresses, evidence)]."""
    groups = defaultdict(list)
    for src, evs in by.items():
        errs = [e for e in evs if 400 <= e.status < 500]
        # A relay address asks for little, fails nearly always and never loads page assets.
        if 3 <= len(errs) <= 30 and len(errs) >= 0.7 * len(evs) and not any(ASSET.search(e.path) for e in evs):
            for e in errs:
                groups[e.ua].append(e)
    out = []
    for ua, evs in groups.items():
        evs.sort(key=lambda e: e.ts)
        best = None
        for lo, hi in window(evs, 600, lambda e: e.ts):
            n = hi - lo + 1
            if n < 40 or (best and n <= best[0]):
                continue
            part = evs[lo:hi + 1]
            srcs, paths = {e.src for e in part}, {e.path for e in part}
            if len(srcs) >= 8 and len(paths) >= 0.9 * n:
                best = (n, srcs, len(paths))
        if best:
            out.append((sorted(best[1]), "%d addresses split %d failed paths, same user agent: %s" % (
                len(best[1]), best[2], ua[:80])))
    return out


def safe(s):
    """Log content is attacker controlled: never let it reach the terminal raw."""
    return "".join(c if c.isprintable() else "?" for c in str(s))


# ------------------------------------------------------------------ commands


def cmd_generate(a):
    start = datetime.now(timezone.utc) - timedelta(minutes=11)
    out = open(a.output, "w", encoding="utf-8") if a.output else sys.stdout
    n = 0
    for e in simulate(start, a.seed):
        out.write(FORMATS[a.format](e) + "\n")
        n += 1
    if a.output:
        out.close()
        print("Wrote %d fake log lines to %s" % (n, a.output))


def cmd_send(a):
    u = urlparse(a.to)
    if u.scheme not in ("udp", "tcp") or not u.hostname:
        sys.exit("Use --to udp://host:514 or tcp://host:514")
    kind = socket.SOCK_DGRAM if u.scheme == "udp" else socket.SOCK_STREAM
    fam, _, _, _, addr = socket.getaddrinfo(u.hostname, u.port or 514, type=kind)[0]
    sock = socket.socket(fam, kind)
    sock.connect(addr)
    begin = datetime.now(timezone.utc)
    evs = simulate(begin, a.seed)
    print("Sending %d fake log lines to %s over about %d minutes. Ctrl+C stops." % (
        len(evs), a.to, round((evs[-1].ts - begin).total_seconds() / 60)))
    for i, e in enumerate(evs, 1):
        time.sleep(max(0, (e.ts - datetime.now(timezone.utc)).total_seconds()))
        msg = "<134>%s %s firedrill: %s" % (e.ts.strftime("%b %d %H:%M:%S"), a.hostname, FORMATS[a.format](e))
        sock.send(msg.encode() + (b"\n" if u.scheme == "tcp" else b""))
        if i % 100 == 0:
            print("  %d/%d" % (i, len(evs)), flush=True)
    sock.close()
    print("Done. Now look at your alerts, then run: firedrill.py score <flagged source IPs>")


def label(srcs):
    return safe(", ".join(srcs[:3]) + (" and %d more" % (len(srcs) - 3) if len(srcs) > 3 else ""))


CSS = """:root{color-scheme:light dark;--bg:#f6f7f9;--card:#fff;--ink:#17202b;--mute:#5b6776;--line:#dde2e8;--ok:#3b82c4;--bad:#d1453b}
@media(prefers-color-scheme:dark){:root{--bg:#10161d;--card:#19222c;--ink:#e8edf2;--mute:#9aa7b5;--line:#2c3845;--ok:#6fb1ea;--bad:#ff7b6f}}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,sans-serif}main{max-width:900px;margin:auto;padding:32px 16px}
h1{font-size:28px;margin:0}h2{font:600 17px ui-monospace,Consolas,monospace;margin:0;overflow-wrap:anywhere}.m{color:var(--mute);font-size:14px}
section{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:18px;margin:16px 0}svg{width:100%;height:44px;margin-top:10px}
.f{border-top:1px solid var(--line);margin-top:12px;padding-top:12px}code{font-size:14px;overflow-wrap:anywhere}.high{color:var(--bad)}"""


def strip(evs):
    """One tick per request, red for client errors, so the rhythm of a source is visible."""
    evs = sorted(evs, key=lambda e: e.ts)
    if len(evs) > 600:
        evs = evs[::len(evs) // 600 + 1]
    span = (evs[-1].ts - evs[0].ts).total_seconds() or 1
    ticks = "".join('<path d="M%.1f %dV40" stroke="var(--%s)"/>' % (
        5 + 990 * (e.ts - evs[0].ts).total_seconds() / span, 4 if 400 <= e.status < 500 else 16,
        "bad" if 400 <= e.status < 500 else "ok") for e in evs)
    return ('<svg viewBox="0 0 1000 44" preserveAspectRatio="none" role="img" aria-label="Requests over time" '
            'stroke-width="1.5">%s</svg>' % ticks)


def report(rows, sources, events):
    """Self-contained HTML. Everything taken from a log is escaped: it is attacker controlled."""
    x, out = (lambda v: html.escape(safe(v))), []
    for srcs, h, evs in rows:
        first, last = min(e.ts for e in evs), max(e.ts for e in evs)
        out.append('<section><h2>%s</h2><div class="m">%d requests, %s to %s</div>%s' % (
            x(label(srcs)), len(evs), first.strftime("%Y-%m-%d %H:%M:%S"), last.strftime("%Y-%m-%d %H:%M:%S %Z"), strip(evs)))
        for k, v in h.items():
            out.append('<div class="f"><b>%s %s</b> <span class="m"><span class="%s">%s confidence</span>, ATT&amp;CK %s</span>'
                       '<br><code>%s</code><br>Next: %s</div>' % (k, DRILLS[k][1], CONFIDENCE[k], CONFIDENCE[k],
                                                               ATTACK[k], x(v), NEXT[k]))
        out.append("</section>")
    return ('<!DOCTYPE html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">'
            '<title>Agentic hunt report</title><style>%s</style><main><h1>Agentic hunt report</h1><p class="m">%d requests from '
            '%d sources. Each tick is one request; tall red ticks are client errors. A finding is a lead, not proof of an AI '
            'agent.</p>%s</main></html>' % (CSS, events, sources, "".join(out) or "<section>Nothing found.</section>"))


def scorecard(found, noisy):
    """found: set of drill ids. noisy: benign addresses that were flagged."""
    print("\n  AGENTIC FIRE DRILL\n  " + "-" * 66)
    for k, (ip, name, _) in DRILLS.items():
        print("  %-6s %-3s %-24s %-15s %s" % ("CAUGHT" if k in found else "MISSED", k, name, ip,
                                            CONFIDENCE[k] + " confidence"))
    print("  " + "-" * 66)
    print("  Coverage %d/%d    False alarms %d%s\n" % (
        len(found), len(DRILLS), len(noisy), (": " + ", ".join(sorted(noisy))) if noisy else ""))


def cmd_score(a):
    ips = set(re.findall(r"\d+\.\d+\.\d+\.\d+", " ".join(a.ips) if a.ips else sys.stdin.read()))
    found = {k for k, v in DRILLS.items() if v[0] in ips} | ({"D9"} if ips & set(RELAY) else set())
    scorecard(found, {i for i in ips if i.startswith("203.0.113.")})
    for k, (ip, name, why) in DRILLS.items():
        if k not in found:
            print("  %s %s: %s\n     -> detections/README.md#%s" % (k, name, why, k.lower()))


def cmd_check(a):
    by, bad, total = defaultdict(list), 0, 0
    allow = set(a.allow or [])
    for name in a.files:
        with (contextlib.nullcontext(sys.stdin) if name == "-" else (gzip.open if name.endswith(".gz") else open)(
                name, "rt", encoding="utf-8", errors="replace")) as fh:
            for e in parse(fh):
                total += 1
                if e is None:
                    bad += 1
                elif e.src not in allow:
                    by[e.src].append(e)
    res = {src: h for src, h in ((s, analyse(v)) for s, v in by.items()) if h}
    rank = {"high": 0, "medium": 1, "low": 2}
    rows = [([src], h, by[src]) for src, h in res.items()]
    rows += [(srcs, {"D9": why}, [e for x in srcs for e in by[x]]) for srcs, why in relays(by)]
    rows.sort(key=lambda x: (min(rank[CONFIDENCE[k]] for k in x[1]), -len(x[1])))
    if a.html:
        with open(a.html, "w", encoding="utf-8") as fh:
            fh.write(report(rows, len(by), total - bad))
        print("Report written to %s" % a.html, file=sys.stderr)
    if a.json:
        for srcs, h, evs in rows:
            print(json.dumps({"src": srcs, "requests": len(evs), "findings": [
                {"id": k, "name": DRILLS[k][1], "confidence": CONFIDENCE[k], "attack": ATTACK[k], "evidence": v}
                for k, v in h.items()]}))
    elif a.drill:
        found = {k for k, v in DRILLS.items() if k in res.get(v[0], {})}
        found |= {"D9" for srcs, h, _ in rows if "D9" in h and set(srcs) & set(RELAY)}
        scorecard(found, {x for srcs, _, _ in rows for x in srcs if x.startswith("203.0.113.")})
    else:
        for srcs, h, evs in rows:
            print("\n%s  (%d requests)" % (label(srcs), len(evs)))
            for k, v in h.items():
                print("  %-7s %s %-24s %s" % (CONFIDENCE[k], k, DRILLS[k][1], safe(v)))
        print("\n%d findings from %d sources. A finding is a lead, not proof of an AI agent." % (
            sum(len(h) for _, h, _ in rows), len(by)))
    if bad:
        print("%d of %d lines could not be read." % (bad, total), file=sys.stderr)
    if total and bad == total:
        sys.exit("No readable lines: is this a combined, JSON, key=value or IIS W3C web log?")


class Live:
    """Rolling one-hour view. Feed events, sweep now and then, get only the findings that are new."""

    def __init__(self):
        self.by, self.dirty, self.seen, self.now = defaultdict(list), set(), set(), None

    def feed(self, e):
        self.by[e.src].append(e)
        self.dirty.add(e.src)
        self.now = max(self.now or e.ts, e.ts)

    def sweep(self):
        new = []
        for src in [s for s, v in self.by.items() if (self.now - v[0].ts).total_seconds() > 3600]:
            self.by[src] = [e for e in self.by[src] if (self.now - e.ts).total_seconds() <= 3600]
            if not self.by[src]:
                del self.by[src]
        for src in self.dirty & set(self.by):
            for k, v in analyse(self.by[src]).items():
                if (src, k) not in self.seen:
                    self.seen.add((src, k))
                    new.append(([src], k, v))
        self.dirty.clear()
        for srcs, v in relays(self.by):
            if not any((x, "D9") in self.seen for x in srcs):
                new.append((srcs, "D9", v))
            self.seen.update((x, "D9") for x in srcs)
        return new


def follow(name):
    """Yield new lines as they are written, like tail -F. Yields None when idle."""
    fh = open(name, encoding="utf-8", errors="replace")
    fh.seek(0, os.SEEK_END)
    part = ""
    while True:
        chunk = fh.readline()
        if chunk:
            part += chunk
            if part.endswith("\n"):
                yield part
                part = ""
            continue
        yield None
        time.sleep(0.5)
        try:
            st = os.stat(name)
            if st.st_ino != os.fstat(fh.fileno()).st_ino or st.st_size < fh.tell():      # rotated or truncated
                fh.close()
                fh, part = open(name, encoding="utf-8", errors="replace"), ""
        except FileNotFoundError:
            pass


def cmd_watch(a):
    live, allow, last = Live(), set(a.allow or []), time.monotonic()
    print("Watching %s. Ctrl+C stops." % a.file, flush=True)
    fields = []                                                    # keeps the IIS header between lines
    for line in follow(a.file):
        if line and line.startswith("#Fields:"):
            fields = [line]
        elif line:
            for e in parse(fields + [line]):
                if e and e.src not in allow:
                    live.feed(e)
        if live.dirty and time.monotonic() - last >= a.every:
            for srcs, k, v in live.sweep():
                print("%s  %-6s %s %-22s %s  %s" % (live.now.strftime("%H:%M:%S"), CONFIDENCE[k], k, DRILLS[k][1],
                                                   label(srcs), safe(v)), flush=True)
            last = time.monotonic()


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version=__version__)
    s = p.add_subparsers(dest="cmd", required=True)
    g = s.add_parser("generate", help="write fake drill logs to a file or stdout")
    g.add_argument("-o", "--output")
    g.set_defaults(fn=cmd_generate)
    n = s.add_parser("send", help="replay the drill to a SIEM by syslog, in real time")
    n.add_argument("--to", required=True, help="udp://host:514 or tcp://host:514")
    n.add_argument("--hostname", default="firedrill", help="syslog host name (your SIEM log source identifier)")
    n.set_defaults(fn=cmd_send)
    for x in (g, n):
        x.add_argument("-f", "--format", choices=sorted(FORMATS), default="json")
        x.add_argument("--seed", type=int, default=7)
    c = s.add_parser("score", help="score the source IPs that your SIEM flagged")
    c.add_argument("ips", nargs="*", help="flagged IPs (or pipe any text that contains them)")
    c.set_defaults(fn=cmd_score)
    k = s.add_parser("check", help="run the reference logic on web logs")
    k.add_argument("files", nargs="+", help="log files, .gz files, or - for stdin")
    k.add_argument("--allow", action="append", help="source IP to ignore, such as your own scanner (repeatable)")
    k.add_argument("--json", action="store_true", help="one JSON result per line")
    k.add_argument("--html", metavar="FILE", help="also write a visual report")
    k.add_argument("--drill", action="store_true", help="print the scorecard for a generated drill")
    k.set_defaults(fn=cmd_check)
    w = s.add_parser("watch", help="follow a live log and print new findings")
    w.add_argument("file")
    w.add_argument("--allow", action="append", help="source IP to ignore (repeatable)")
    w.add_argument("--every", type=float, default=5, metavar="SECONDS", help="seconds between checks (default 5)")
    w.set_defaults(fn=cmd_watch)
    a = p.parse_args(argv)
    try:
        a.fn(a)
    except KeyboardInterrupt:
        print("Stopped.")
    except (OSError, EOFError) as err:
        sys.exit("Error: %s" % err)


if __name__ == "__main__":
    main()
