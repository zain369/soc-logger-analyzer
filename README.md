# SOC Log Analyzer (SIEM-Lite)

A lightweight security log analyzer that triages Linux authentication logs
the way a Tier-1 SOC analyst would: it detects brute-force attempts,
successful logins after repeated failures, and logins for sensitive
accounts, then maps each finding to MITRE ATT&CK and writes a report an
analyst can escalate.

Built to demonstrate security monitoring, log analysis, and incident
detection skills (SIEM concepts, NIST CSF Detect function, MITRE ATT&CK).

## Detections

| Detection | Logic | MITRE ATT&CK |
| --- | --- | --- |
| SSH brute force | ≥ 5 failed passwords from one IP in 10 minutes | T1110 Brute Force |
| Possible compromise | Successful login from an IP after ≥ 3 failures | T1078 Valid Accounts |
| Sensitive account login | Successful root/admin login | T1078.003 Local Accounts |
| Invalid-user probing | ≥ 5 attempts for non-existent users from one IP | T1110 / T1589 |

## Usage

```bash
# Analyse the bundled sample log
python soc_analyzer.py sample_logs/auth.log

# Analyse a real log and write a Markdown incident report
python soc_analyzer.py /var/log/auth.log --report report.md

# Tune the brute-force threshold
python soc_analyzer.py auth.log --threshold 10 --window-minutes 5
```

No third-party dependencies — Python 3.10+ standard library only.

## Sample output

```
[HIGH] SSH brute force from 203.0.113.45 — 12 failed logins in 4 minutes (T1110)
[CRITICAL] Successful login for 'deploy' from 203.0.113.45 after 12 failures (T1078)
```

## Skills demonstrated

Security monitoring & log analysis · Incident detection and triage ·
MITRE ATT&CK mapping · NIST CSF (Detect) · Python automation for SOC workflows

## Author

Ahmed Zain — BEng (Hons) Computer Engineering (Cyber Security),
Middle East College, Muscat, Oman.
