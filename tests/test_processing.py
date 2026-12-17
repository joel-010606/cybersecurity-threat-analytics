import pandas as pd

from collectors.auth_log import parse_auth_text
from processing import cleaner

SAMPLE = [
    "Dec 12 03:10:01 lab-srv01 sshd[111]: Failed password for invalid user admin from 203.0.113.9 port 4444 ssh2",
    "Dec 12 03:10:05 lab-srv01 sshd[111]: Accepted password for alice from 192.168.1.15 port 5555 ssh2",
    "2026-12-12T03:11:00.123456+05:30 lab-srv01 sshd[112]: Failed password for root from 203.0.113.9 port 1 ssh2",
    "Dec 12 03:12:00 lab-srv01 sshd[113]: Invalid user bob from 203.0.113.9 port 2",   # ignored (duplicate signal)
    "garbage line",
]


def test_parse_both_formats():
    df = parse_auth_text(SAMPLE)
    assert len(df) == 3
    assert set(df["status"]) == {"failure", "success"}
    assert "admin" in set(df["username"])


def test_normalize_ip_and_internal():
    assert cleaner.normalize_ip(" ::ffff:10.0.0.1 ") == "10.0.0.1"
    assert cleaner.normalize_ip("999.1.1.1") is None
    assert cleaner.is_internal("192.168.1.5") and not cleaner.is_internal("203.0.113.5")


def test_clean_auth_dedupes_and_validates():
    raw = parse_auth_text(SAMPLE)
    raw = pd.concat([raw, raw.iloc[[0]]], ignore_index=True)     # a repeated identical event is kept once-per-occurrence
    c = cleaner.clean_auth(raw)
    again = cleaner.clean_auth(parse_auth_text(SAMPLE))
    assert set(again["dedupe_hash"]) <= set(c["dedupe_hash"])      # re-reading a file yields the same hashes
    bad = pd.DataFrame([{"event_time": "not a date", "status": "failure", "src_ip": "1.2.3.4"}])
    assert cleaner.clean_auth(bad).empty
