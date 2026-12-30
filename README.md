# Agentic Fire Drill

**Would your SOC see an AI agent attack? Find out in ten minutes, without attacking anything.**

Agentic Fire Drill sends **fake web logs** to your SIEM that imitate how AI attack agents such as ARTEX behave. You then compare your alerts with the scorecard and see which behaviours you miss.

![Three of these six are attacks](docs/puzzle.png)

Which three? [See the answers](docs/answers.png).

- **Safe.** It only writes log lines. No request goes to any web server and there is no exploit in this repository.
- **Works anywhere.** Splunk, Microsoft Sentinel, QRadar, Elastic, F5 BIG-IP, or just a log file. One Python file, no dependencies.
- **Behaviour first.** An attacker changes a user agent in one line. Changing how an agent works is harder, so only one of the nine drills uses names.

[Version française](docs/README.fr.md)

## Try it now

You need Python 3.8 or later.

```bash
python3 firedrill.py generate -f json -o drill.log    # write the fake logs
python3 firedrill.py check --drill drill.log          # the reference logic finds 9/9
```

## Test your SIEM

1. **Tell your SOC first.** The drill is meant to raise alerts. Every line uses reserved documentation addresses (198.51.100.0/24 and 203.0.113.0/24), and the `json` and `f5` formats also carry the host `drill.example`, so the data is easy to filter out later.
2. **Send the drill.** It runs in real time, for about ten minutes:
   ```bash
   python3 firedrill.py send --to udp://siem.example:514 -f f5
   ```
   Formats: `json`, `f5` (key=value, as from an F5 request logging profile) and `combined` (nginx, Apache). Make sure your SIEM parses the format before you judge the result.
3. **Score it.** Give it the source addresses that your SIEM flagged:
   ```bash
   python3 firedrill.py score 198.51.100.11 198.51.100.13
   ```

Addresses in 203.0.113.0/24 are ordinary users, a monitor, a partner API and a mobile carrier. Flagging one counts as a false alarm.

## The nine drills

| ID | Behaviour | What to notice | Confidence |
|---|---|---|---|
| D1 | Known framework marker | User agent or probe path that names an attack framework | High |
| D2 | Calibration probe | Asks for a page that cannot exist, then starts guessing | Medium |
| D3 | Fast enumeration | 50+ client errors on 50+ paths inside one minute | Medium |
| D4 | Toolbox | 3+ attack or script tools from one address in an hour | Medium |
| D5 | Metronome login spray | Failed logins at an almost perfectly even interval | Medium |
| D6 | Think-act rhythm | Short bursts, pauses while a model thinks, new paths each time | Low |
| D7 | Object ID walk | 20+ neighbouring account or customer IDs read in a row | Medium |
| D8 | Follow-through | Success after many failures, or a script answering in an upload folder | High |
| D9 | Rotating relay | Many addresses share one user agent and split one list of guesses | Medium |

Missed one? [detections/](detections/README.md) has the logic, usual false positives, MITRE ATT&CK mapping and queries for each SIEM. Found something real? Follow the [response playbook](docs/playbook.md).

## Hunt in your real logs

The same logic runs on your own web logs (combined, JSON lines, key=value or IIS W3C, also `.gz`):

```bash
python3 firedrill.py check /var/log/nginx/access.log* --allow 192.0.2.10 --html report.html
```

![Hunt report](docs/report.png)

The report draws one tick per request, so you can see the rhythm: a steady beat, bursts with pauses, or a wall of errors.

`--allow` skips your own scanner. `--json` gives one result per line. Everything stays on your machine.

Or follow a live log and print findings as they appear:

```bash
python3 firedrill.py watch /var/log/nginx/access.log
```

```
09:13:17  medium D5 Metronome login spray  198.51.100.15  85 failed logins, one every 1.0 s
09:20:10  high   D8 Follow-through         198.51.100.18  login succeeded after 25 failures
09:20:10  medium D7 Object ID walk         198.51.100.17  20+ neighbouring IDs under /api/accounts/
```

## What has been tested

| Part | Tested how | Not tested |
|---|---|---|
| Python logic | 25 randomised drills in 3 log formats: every behaviour found, no false alarms | Real attacks |
| False alarms | 61,000 requests from two public [Elastic sample logs](https://github.com/elastic/examples): none flagged | Timing rules (D3, D5, D6, D9): these samples squeeze each hour into one minute |
| Sentinel and Elastic queries | Parsed without errors by Kusto and ES\|QL parsers | Running on a live workspace |
| Sigma rules | `sigma check` | Live platform |
| Splunk and QRadar queries, F5 iRule | Reviewed only | Live platform |

## Limits

- **A finding is a lead, not proof of AI.** Ordinary scanners share many of these behaviours. No web log can prove that a model was driving.
- **9/9 is not "secure".** It means your rules saw these nine simulations. The reference logic and the simulations were written together, so real attacks will be messier.
- **Slow, distributed or valid-session attacks** can pass under all of this. D9 catches a simple address rotation, but an attacker who also changes user agents will avoid it.
- **No SIEM query has run on a live platform yet.** Please report what needs fixing.
- `check` keeps events in memory. Split very large files.

## Contributing

The most useful contributions are fixes from a real SIEM, false-positive stories, and new drills based on published incident reports. Never post real client logs in an issue.

## Credits

Framework names and probe markers come from public reporting, mostly collected by [ThreatDefence/agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) (MIT). Use that project for full ARTEX rules and indicators. This one helps you test whether your detections work.

MIT licensed.
