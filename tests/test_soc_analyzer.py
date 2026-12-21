import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from soc_analyzer import analyse, parse_log

SAMPLE = os.path.join(os.path.dirname(__file__), "..", "sample_logs", "auth.log")


def test_sample_log_detections():
    with open(SAMPLE) as fh:
        findings = analyse(parse_log(fh.read()))
    titles = " ".join(f.title for f in findings)
    assert "brute force" in titles
    assert "Successful login for 'deploy'" in titles
    assert "Invalid-user probing" in titles
    assert "Sensitive account login" in titles
    assert any(f.severity == "CRITICAL" for f in findings)


def test_clean_log_has_no_findings():
    log = ("Dec 21 09:00:00 server sshd[1]: Accepted password for ahmed "
           "from 192.0.2.11 port 50001 ssh2\n")
    assert analyse(parse_log(log)) == []
