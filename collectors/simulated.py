"""SIMULATED test data. Everything produced here is tagged data_origin='simulated'.
Attacker addresses use RFC 5737 documentation ranges, so nothing here can point at a real host."""
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

import numpy as np
import pandas as pd

import config

ATTACKERS = {"bruteforce": "203.0.113.45", "success_after": "198.51.100.23",
             "spray": "198.51.100.77", "scanner": "203.0.113.99"}


def generate(seed: int = 42) -> dict[str, pd.DataFrame]:
    rng = np.random.default_rng(seed)
    now = datetime.now(timezone.utc).replace(microsecond=0)
    auth, net = [], []

    def a(t, host, user, ip, status, method="password"):
        auth.append({"event_time": t, "host": host, "username": user, "src_ip": ip,
                     "status": status, "method": method})

    # baseline: normal users on the internal lab network, mostly successful
    users = ["alice", "bob", "carol", "dave"]
    for h in range(24):
        for _ in range(int(rng.integers(3, 9))):
            t = now - timedelta(hours=h, seconds=int(rng.integers(0, 3600)))
            a(t, rng.choice(["lab-ws01", "lab-srv01"]), rng.choice(users),
              f"192.168.1.{int(rng.integers(10, 40))}", "success" if rng.random() > 0.05 else "failure")

    # 1) brute force: 80 failures / ~4 min
    t0 = now - timedelta(hours=3)
    for i in range(80):
        a(t0 + timedelta(seconds=3 * i), "lab-srv01", rng.choice(["root", "admin", "ubuntu", "test"]),
          ATTACKERS["bruteforce"], "failure")
    # 2) success after failures
    t0 = now - timedelta(hours=2)
    for i in range(18):
        a(t0 + timedelta(seconds=20 * i), "lab-srv01", "admin", ATTACKERS["success_after"], "failure")
    a(t0 + timedelta(seconds=380), "lab-srv01", "admin", ATTACKERS["success_after"], "success")
    # 3) password spray: 15 users x 2 attempts
    t0 = now - timedelta(hours=5)
    for i, u in enumerate([f"user{n:02d}" for n in range(15)] * 2):
        a(t0 + timedelta(seconds=15 * i), "lab-srv01", u, ATTACKERS["spray"], "failure")
    # 4) off-hours internal login (03:00 in BUSINESS_TZ)
    tz = ZoneInfo(config.BUSINESS_TZ)
    local = now.astimezone(tz).replace(hour=3, minute=12, second=0)
    if local.astimezone(timezone.utc) > now:
        local -= timedelta(days=1)
    a(local.astimezone(timezone.utc), "lab-ws01", "alice", "192.168.1.15", "success")

    # network baseline
    for _ in range(700):
        src = f"192.168.1.{int(rng.integers(10, 20))}"
        net.append({"event_time": now - timedelta(seconds=int(rng.integers(0, 86400))),
                    "src_ip": src, "src_port": int(rng.integers(30000, 60000)),
                    "dst_ip": f"192.0.2.{int(rng.integers(1, 60))}",
                    "dst_port": int(rng.choice([443, 443, 443, 80, 53, 22, 123])),
                    "protocol": rng.choice(["tcp", "tcp", "udp"]),
                    "service": None, "bytes_total": int(rng.lognormal(8, 1.2)),
                    "duration": float(rng.random() * 5), "conn_state": "SF"})
    # port scan: 60 ports / 40 s
    t0 = now - timedelta(hours=1)
    for p in range(1, 61):
        net.append({"event_time": t0 + timedelta(seconds=int(p * 0.6)), "src_ip": ATTACKERS["scanner"],
                    "src_port": 40000 + p, "dst_ip": "192.168.1.20", "dst_port": 20 + p * 7,
                    "protocol": "tcp", "bytes_total": 0, "duration": 0.0, "conn_state": "S0"})
    # exfil-like volume spike from one internal host
    t0 = now - timedelta(hours=2)
    for i in range(5):
        net.append({"event_time": t0 + timedelta(minutes=i * 5), "src_ip": "192.168.1.33",
                    "src_port": 50000 + i, "dst_ip": "192.0.2.200", "dst_port": 443, "protocol": "tcp",
                    "bytes_total": 160_000_000, "duration": 120.0, "conn_state": "SF"})

    stamp = now.strftime("%Y-%m-%d %H:%M:%S")
    ti = pd.DataFrame([{"indicator": ATTACKERS["bruteforce"], "indicator_type": "ip",
                        "source": "SIMULATED-FEED", "score": 92, "reports": 143, "country": "ZZ",
                        "details": "simulated indicator for testing", "fetched_at": stamp,
                        "data_origin": "simulated"}])
    d = lambda days: (now - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")
    vulns = pd.DataFrame([
        {"cve_id": "SIM-CVE-0001", "source": "SIMULATED", "description": "Simulated actively exploited RCE",
         "cvss_score": 9.8, "severity": "Critical", "published": d(3), "date_added": d(2),
         "known_exploited": 1, "vendor": "SimVendor", "product": "SimApp", "fetched_at": stamp},
        {"cve_id": "SIM-CVE-0002", "source": "SIMULATED", "description": "Simulated critical auth bypass",
         "cvss_score": 9.1, "severity": "Critical", "published": d(6), "date_added": None,
         "known_exploited": 0, "vendor": "SimVendor", "product": "SimGateway", "fetched_at": stamp},
        {"cve_id": "SIM-CVE-0003", "source": "SIMULATED", "description": "Simulated medium XSS",
         "cvss_score": 5.4, "severity": "Medium", "published": d(10), "date_added": None,
         "known_exploited": 0, "vendor": "SimVendor", "product": "SimPortal", "fetched_at": stamp},
    ]).assign(data_origin="simulated")
    return {"auth": pd.DataFrame(auth), "net": pd.DataFrame(net), "ti": ti, "vulns": vulns}
