# Agentic Fire Drill

**Would your SOC see an AI agent attack? Find out in ten minutes, without attacking anything.**

Agentic Fire Drill sends **fake web logs** to your SIEM that imitate how AI attack agents such as ARTEX behave. You then compare your alerts with the scorecard and see which behaviours you miss.

![Scorecard](docs/scorecard.png)

- **Safe.** It only writes log lines. No request goes to any web server and there is no exploit in this repository.
- **Works anywhere.** Splunk, Microsoft Sentinel, QRadar, Elastic, F5 BIG-IP, or just a log file. One Python file, no dependencies.
- **Behaviour first.** An attacker changes a user agent in one line. Changing how an agent works is harder, so only one of the eight drills uses names.

[Version française](docs/README.fr.md)

## Try it now

You need Python 3.8 or later.

```bash
python3 firedrill.py generate -f json -o drill.log    # write the fake logs
python3 firedrill.py check --drill drill.log          # the reference logic finds 8/8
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

## The eight drills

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

Missed one? [detections/](detections/README.md) has the logic, usual false positives and queries for each SIEM.

## Hunt in your real logs

The same logic runs on your own web logs (combined, JSON lines, key=value or IIS W3C, also `.gz`):

```bash
python3 firedrill.py check /var/log/nginx/access.log* --allow 192.0.2.10
```

`--allow` skips your own scanner. `--json` gives one result per line. Everything stays on your machine.

## Limits

- **A finding is a lead, not proof of AI.** Ordinary scanners share many of these behaviours. No web log can prove that a model was driving.
- **8/8 is not "secure".** It means your rules saw these eight simulations. The reference logic and the simulations were written together, so real attacks will be messier.
- **Slow, distributed or valid-session attacks** can pass under all of this. The logic groups by source address, so rotating proxies weaken it.
- **Queries are not yet verified on live SIEMs.** The Python logic is tested. The SIEM versions are translations, so please report what needs fixing.
- `check` keeps events in memory. Split very large files.

## Contributing

The most useful contributions are fixes from a real SIEM, false-positive stories, and new drills based on published incident reports. Never post real client logs in an issue.

## Credits

Framework names and probe markers come from public reporting, mostly collected by [ThreatDefence/agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) (MIT). Use that project for full ARTEX rules and indicators. This one helps you test whether your detections work.

MIT licensed.
