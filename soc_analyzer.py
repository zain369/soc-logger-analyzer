"""Triage Linux auth logs: brute force, compromise, sensitive logins.

Standard library only. Parses sshd ``Failed password`` / ``Accepted
password`` lines (with or without a leading syslog timestamp) and applies
simple, explainable detection rules mapped to MITRE ATT&CK.
"""

import argparse
import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta

FAILED_RE = re.compile(
    r"(?:(?P<ts>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+\S+\s+)?"
    r"sshd\[\d+\]: Failed password for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>[\d.]+) port \d+"
)
ACCEPTED_RE = re.compile(
    r"(?:(?P<ts>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+\S+\s+)?"
    r"sshd\[\d+\]: Accepted (?:password|publickey) for (?P<user>\S+) "
    r"from (?P<ip>[\d.]+) port \d+"
)
INVALID_RE = re.compile(r"sshd\[\d+\]: Invalid user (?P<user>\S+) from (?P<ip>[\d.]+)")

SENSITIVE_USERS = {"root", "admin", "administrator"}


@dataclass
class Event:
    kind: str  # "failed" | "accepted" | "invalid"
    user: str
    ip: str
    when: datetime | None


@dataclass
class Finding:
    severity: str
    title: str
    detail: str
    mitre: str

    def __str__(self) -> str:
        return f"[{self.severity}] {self.title} — {self.detail} ({self.mitre})"


def _parse_ts(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        return datetime.strptime(f"{datetime.now().year} {raw}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None


def parse_log(text: str) -> list[Event]:
    events: list[Event] = []
    for line in text.splitlines():
        for kind, pattern in (("failed", FAILED_RE), ("accepted", ACCEPTED_RE),
                              ("invalid", INVALID_RE)):
            match = pattern.search(line)
            if match:
                groups = match.groupdict()
                events.append(Event(kind, groups["user"], groups["ip"],
                                    _parse_ts(groups.get("ts"))))
                break
    return events


def analyse(events: list[Event], threshold: int = 5,
            window_minutes: int = 10) -> list[Finding]:
    findings: list[Finding] = []
    failures_by_ip: dict[str, list[Event]] = defaultdict(list)
    invalid_by_ip: dict[str, int] = defaultdict(int)
    for event in events:
        if event.kind == "failed":
            failures_by_ip[event.ip].append(event)
        elif event.kind == "invalid":
            invalid_by_ip[event.ip] += 1

    for ip, failures in failures_by_ip.items():
        # Sliding window when timestamps exist, otherwise total count.
        burst = len(failures)
        if all(f.when for f in failures):
            times = sorted(f.when for f in failures)
            window = timedelta(minutes=window_minutes)
            burst = max(
                sum(1 for t in times if start <= t <= start + window)
                for start in times
            )
        if burst >= threshold:
            users = sorted({f.user for f in failures})
            findings.append(Finding(
                "HIGH", f"SSH brute force from {ip}",
                f"{burst} failed logins within {window_minutes} minutes "
                f"targeting {', '.join(users)}",
                "MITRE ATT&CK T1110 Brute Force",
            ))

    for ip, count in invalid_by_ip.items():
        if count >= threshold:
            findings.append(Finding(
                "MEDIUM", f"Invalid-user probing from {ip}",
                f"{count} attempts for non-existent users",
                "MITRE ATT&CK T1110 Brute Force",
            ))

    for event in events:
        if event.kind != "accepted":
            continue
        prior = len(failures_by_ip.get(event.ip, []))
        if prior >= 3:
            findings.append(Finding(
                "CRITICAL",
                f"Successful login for '{event.user}' from {event.ip}",
                f"accepted after {prior} failed attempts — possible compromise, "
                "escalate and verify with the account owner",
                "MITRE ATT&CK T1078 Valid Accounts",
            ))
        if event.user in SENSITIVE_USERS:
            findings.append(Finding(
                "HIGH", f"Sensitive account login: '{event.user}' from {event.ip}",
                "direct privileged login should be reviewed against change records",
                "MITRE ATT&CK T1078.003 Local Accounts",
            ))
    return findings


def render_report(findings: list[Finding], source: str) -> str:
    lines = [f"# SOC Log Analysis Report — {source}", ""]
    if not findings:
        lines.append("No detections. No brute-force, compromise, or sensitive-login "
                     "patterns were found in this log.")
    for finding in findings:
        lines.append(f"- **[{finding.severity}] {finding.title}** — "
                     f"{finding.detail}. _{finding.mitre}_")
    lines += ["", "## Recommended next steps",
              "1. Verify critical/high findings with account owners.",
              "2. Block or watchlist attacking IPs at the firewall.",
              "3. Enforce key-only SSH, fail2ban-style throttling, and MFA.",
              "4. Preserve the original log for evidence before rotation."]
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("logfile")
    parser.add_argument("--threshold", type=int, default=5)
    parser.add_argument("--window-minutes", type=int, default=10)
    parser.add_argument("--report", help="Also write a Markdown report to this path")
    args = parser.parse_args()

    with open(args.logfile) as fh:
        events = parse_log(fh.read())
    findings = analyse(events, args.threshold, args.window_minutes)
    print(f"Parsed {len(events)} authentication events from {args.logfile}")
    if findings:
        for finding in findings:
            print(finding)
    else:
        print("No detections.")
    if args.report:
        with open(args.report, "w") as fh:
            fh.write(render_report(findings, args.logfile))
        print(f"Report written to {args.report}")


if __name__ == "__main__":
    main()
