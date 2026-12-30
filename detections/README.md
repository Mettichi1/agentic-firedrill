# Detection logic

Rules D1 to D8 group web requests by source address. D9 looks across addresses. If you are behind a CDN or proxy, use the real client address.

| Drill | Splunk | Sentinel | QRadar | Elastic | Sigma |
|---|---|---|---|---|---|
| D1 | Full | Full | Full | Full | Yes |
| D2 | Full | Simplified | Simplified | Simplified | |
| D3 | Full | Full | Full | Full | |
| D4 | Full | Full | Full | Full | |
| D5 | Full | Full | Simplified | Simplified | |
| D6 | Full | Full | Use `check` | Use `check` | |
| D7 | Full | Full | Full | Full | |
| D8 | Full | Full | Query + rule | Full | Upload folder only |
| D9 | Full | Full | Simplified | Simplified | |

Files: [splunk.spl](splunk.spl), [sentinel.kql](sentinel.kql), [qradar.aql](qradar.aql), [elastic.esql](elastic.esql), [sigma/](sigma), [f5_irule.tcl](f5_irule.tcl).

"Full" describes the logic. The Sentinel and Elastic files pass a syntax parser, but none of these has been run on a live platform yet. Rules that use fixed one-minute or one-hour slots can miss a burst that falls across two slots.

**F5 BIG-IP:** the iRule covers D1 and D4 plus an error burst, and only logs by default. Create the address data groups `dg_artex_ioc_ip` and `dg_artex_allow_ip` first, even if they are empty. Test it outside production.

## D1
**Logic:** the user agent or path contains a known framework marker.
**False positives:** your own authorized tests.
**Next step:** see what else that address did, and whether anything answered 200.

## D2
**Logic:** a 404 on a made-up path, then 20+ different failed paths within five minutes. Tools do this to learn what "not found" looks like.
**False positives:** vulnerability scanners you pay for.
**Next step:** look for the same made-up path from other addresses.

## D3
**Logic:** 50+ client errors on 50+ different paths in 60 seconds.
**False positives:** a broken site release, or a search bot after a migration.
**Next step:** list the paths that did *not* fail.

## D4
**Logic:** three or more tool families (sqlmap, nuclei, curl, python, headless browser and so on) from one address in an hour.
**False positives:** company offices, developers and shared carrier addresses.
**Next step:** check whether the tools hit the same pages in turn.

## D5
**Logic:** 60 failed logins that keep an even beat.
**False positives:** a broken service or app retrying with an expired password. Usually one account, while a spray uses many.
**Next step:** count the accounts, then look for a success (D8).

## D6
**Logic:** eight or more short bursts separated by pauses of 5 to 90 seconds, nearly all new paths, many errors, no page assets loaded.
**False positives:** manual testers and some crawlers. This is an experimental heuristic: hunt with it, never block on it.
**Next step:** read the requests in order. Does each burst react to the previous answers?

## D7
**Logic:** 20+ neighbouring numeric IDs read successfully in an hour.
**False positives:** partner synchronisation and internal batch jobs.
**Next step:** check whether one session could read objects that belong to other customers. If so, treat it as a data breach.

## D8
**Logic:** a login succeeds after 20+ failures, or a script answers 200 from an upload folder.
**False positives:** shared addresses, or applications that serve scripts there by design.
**Next step:** treat it as an incident. Reset the account or isolate the server, and keep the logs.

## D9
**Logic:** within ten minutes, 8+ addresses with the same user agent each fail a few times, load no page assets, and together try 40+ different paths with almost no repeats.
**False positives:** search bots that crawl dead links from many addresses.
**Next step:** pivot on the user agent and paths. Blocking the addresses one by one will not keep up.

## MITRE ATT&CK
| Drill | Technique |
|---|---|
| D1, D6 | T1595 Active Scanning |
| D2, D3 | T1595.003 Wordlist Scanning |
| D4 | T1595.002 Vulnerability Scanning |
| D5 | T1110.003 Password Spraying |
| D7 | T1190 Exploit Public-Facing Application (closest match for broken object access) |
| D8 | T1110 Brute Force, T1505.003 Web Shell |
| D9 | T1595.003 Wordlist Scanning, T1090 Proxy |

Load [attack-layer.json](attack-layer.json) in the ATT&CK Navigator to see them on the matrix.
