"""Shared HTTP helper: timeouts, retries, 429 handling. Never logs headers (API keys)."""
import logging
import time

import requests

import config

log = logging.getLogger(__name__)


class FeedError(Exception):
    pass


class RateLimitError(FeedError):
    pass


def get_json(url, *, headers=None, params=None, retries=3, backoff=2.0):
    last = None
    for attempt in range(retries + 1):
        try:
            r = requests.get(url, headers=headers, params=params, timeout=config.HTTP_TIMEOUT)
        except requests.RequestException as e:          # network failure
            last = e
            time.sleep(backoff ** attempt)
            continue
        if r.status_code == 429:
            if attempt == retries:
                raise RateLimitError("rate limit reached (HTTP 429)")
            wait = r.headers.get("Retry-After", "")
            time.sleep(min(int(wait) if wait.isdigit() else backoff ** (attempt + 1), 60))
            continue
        if r.status_code >= 500:
            last = FeedError(f"server error HTTP {r.status_code}")
            time.sleep(backoff ** attempt)
            continue
        if r.status_code in (401, 403):
            raise FeedError(f"authentication rejected (HTTP {r.status_code}) - check API key")
        r.raise_for_status()
        return r.json()
    raise FeedError(f"request failed after {retries + 1} attempts: {type(last).__name__}")
