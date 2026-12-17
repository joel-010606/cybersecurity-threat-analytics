"""Shared detection types and helpers."""
from dataclasses import dataclass

import numpy as np
import pandas as pd


@dataclass
class Alert:
    rule_id: str
    rule_name: str
    severity: str
    confidence: int            # 0-100: how well the evidence supports the finding
    evidence: str
    src_ip: str | None = None
    host: str | None = None
    first_event_time: str | None = None
    last_event_time: str | None = None
    data_origin: str = "live"
    dedupe_key: str = ""


@dataclass
class Context:
    auth: pd.DataFrame
    net: pd.DataFrame
    ti: pd.DataFrame
    vulns: pd.DataFrame
    now: pd.Timestamp


def confidence_label(c: int) -> str:
    return "High" if c >= 80 else "Medium" if c >= 55 else "Low"


def fmt(ts) -> str:
    return pd.Timestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def origin_of(df: pd.DataFrame) -> str:
    if df is None or df.empty or "data_origin" not in df:
        return "live"
    return str(df["data_origin"].mode().iat[0])


def to_ns(series: pd.Series) -> np.ndarray:
    return series.dt.tz_convert(None).to_numpy(dtype="datetime64[ns]")


def sliding_peak(times: np.ndarray, window_seconds: float):
    """Busiest window: returns (count, start_idx, end_idx). `times` must be sorted."""
    w = np.timedelta64(int(window_seconds), "s")
    lo = np.searchsorted(times, times - w, side="left")
    counts = np.arange(len(times)) - lo + 1
    i = int(counts.argmax())
    return int(counts[i]), int(lo[i]), i
