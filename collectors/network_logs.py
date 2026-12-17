"""Authorised lab network metadata: Zeek conn.log (TSV or JSON) and Wireshark CSV export."""
import re
from pathlib import Path

import pandas as pd

ZEEK_MAP = {"id.orig_h": "src_ip", "id.orig_p": "src_port", "id.resp_h": "dst_ip",
            "id.resp_p": "dst_port", "proto": "protocol"}


def read_zeek_conn(path) -> pd.DataFrame:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Zeek conn.log not found: {p}")
    with p.open() as f:
        first = f.readline()
    if first.lstrip().startswith("{"):
        df = pd.read_json(p, lines=True)
    else:
        fields = None
        with p.open() as f:
            for line in f:
                if line.startswith("#fields"):
                    fields = line.rstrip("\n").split("\t")[1:]
                    break
        if not fields:
            raise ValueError("Zeek log has no #fields header")
        df = pd.read_csv(p, sep="\t", comment="#", names=fields,
                         na_values=["-", "(empty)"], low_memory=False)
    df = df.rename(columns=ZEEK_MAP)
    df["event_time"] = pd.to_datetime(df["ts"], unit="s", utc=True)
    ob = pd.to_numeric(df.get("orig_bytes"), errors="coerce").fillna(0)
    rb = pd.to_numeric(df.get("resp_bytes"), errors="coerce").fillna(0)
    df["bytes_total"] = ob + rb
    return df


def read_wireshark_csv(path) -> pd.DataFrame:
    """Wireshark 'File > Export Packet Dissections > As CSV'. Set View > Time Display Format to
    'UTC Date and Time of Day' first, so the Time column is absolute."""
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Wireshark CSV not found: {p}")
    df = pd.read_csv(p)
    missing = {"Time", "Source", "Destination", "Protocol", "Length"} - set(df.columns)
    if missing:
        raise ValueError(f"Wireshark CSV missing columns: {sorted(missing)}")
    if pd.api.types.is_numeric_dtype(df["Time"]):
        raise ValueError("Wireshark 'Time' is relative seconds; switch to UTC date/time and re-export")
    # Info starts with "<srcport> <arrow> <dstport>". The arrow can be '→', '->', '>' or a mangled
    # multi-character symbol depending on Wireshark version / file encoding, so accept any short symbol.
    ports = df.get("Info", pd.Series("", index=df.index)).astype(str).str.extract(
        r"^\s*(\d{1,5})\s+\S{1,4}\s+(\d{1,5})(?=\s|$)")
    return pd.DataFrame({
        "event_time": df["Time"], "src_ip": df["Source"], "dst_ip": df["Destination"],
        "src_port": ports[0], "dst_port": ports[1], "protocol": df["Protocol"],
        "bytes_total": df["Length"], "conn_state": "unknown", "service": None})