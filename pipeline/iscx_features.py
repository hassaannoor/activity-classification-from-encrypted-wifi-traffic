"""ISCXVPN2016 TimeBasedFeatures extractor.

Computes the 23 time-only flow features used by the ISCX VPN/Non-VPN
dataset's TimeBasedFeatures CSVs. These features are direction-aware
(forward = packets sent BY target_mac) but require no IP/port visibility,
so they work on encrypted 802.11 monitor-mode captures.

Time convention (matching the published ISCX CSVs):
  duration, *iat*, active*, idle*  → microseconds
  flowPktsPerSecond, flowBytesPerSecond → per second
"""

from __future__ import annotations
from dataclasses import dataclass
import numpy as np

# Order matters: must match the column order the classifier was trained on.
FEATURE_NAMES = [
    "duration",
    "total_fiat", "total_biat",
    "min_fiat", "max_fiat", "mean_fiat",
    "min_biat", "max_biat", "mean_biat",
    "min_active", "mean_active", "max_active", "std_active",
    "min_idle", "mean_idle", "max_idle", "std_idle",
    "flowPktsPerSecond", "flowBytesPerSecond",
    "min_flowiat", "max_flowiat", "mean_flowiat", "std_flowiat",
]

ACTIVITY_TIMEOUT_S = 5.0  # CICFlowMeter / ISCX default


@dataclass
class Packet:
    ts: float          # absolute timestamp in seconds (epoch or relative)
    length: int        # bytes on the wire
    forward: bool      # True if sent BY the target MAC


def _stats(arr: np.ndarray) -> tuple[float, float, float, float]:
    """Return (min, max, mean, std). Empty → all zeros."""
    if arr.size == 0:
        return 0.0, 0.0, 0.0, 0.0
    return float(arr.min()), float(arr.max()), float(arr.mean()), float(arr.std())


def _iats(times_s: np.ndarray) -> np.ndarray:
    """Inter-arrival times in microseconds."""
    if times_s.size < 2:
        return np.array([], dtype=np.float64)
    return np.diff(times_s) * 1e6


def _active_idle(times_s: np.ndarray, timeout_s: float = ACTIVITY_TIMEOUT_S) -> tuple[np.ndarray, np.ndarray]:
    """Split a packet timeline into active/idle periods. Both returned in microseconds."""
    if times_s.size == 0:
        return np.array([]), np.array([])
    active_durations = []
    idle_durations = []
    active_start = times_s[0]
    last = times_s[0]
    for t in times_s[1:]:
        gap = t - last
        if gap > timeout_s:
            active_durations.append(last - active_start)
            idle_durations.append(gap)
            active_start = t
        last = t
    active_durations.append(last - active_start)
    return np.asarray(active_durations) * 1e6, np.asarray(idle_durations) * 1e6


def extract(packets: list[Packet]) -> dict[str, float]:
    """Compute the 23 ISCX time features for one flow.

    Returns a dict keyed by FEATURE_NAMES. Returns zeros for an empty flow.
    """
    if not packets:
        return {k: 0.0 for k in FEATURE_NAMES}

    packets = sorted(packets, key=lambda p: p.ts)
    times = np.array([p.ts for p in packets], dtype=np.float64)
    sizes = np.array([p.length for p in packets], dtype=np.int64)
    fwd_mask = np.array([p.forward for p in packets], dtype=bool)

    duration_s = float(times[-1] - times[0])
    duration_us = duration_s * 1e6

    flow_iat_us = _iats(times)
    fwd_iat_us = _iats(times[fwd_mask])
    bwd_iat_us = _iats(times[~fwd_mask])
    active_us, idle_us = _active_idle(times)

    pkts_per_s = len(packets) / duration_s if duration_s > 0 else 0.0
    bytes_per_s = float(sizes.sum()) / duration_s if duration_s > 0 else 0.0

    fiat_min, fiat_max, fiat_mean, _ = _stats(fwd_iat_us)
    biat_min, biat_max, biat_mean, _ = _stats(bwd_iat_us)
    act_min, act_max, act_mean, act_std = _stats(active_us)
    idl_min, idl_max, idl_mean, idl_std = _stats(idle_us)
    fl_min, fl_max, fl_mean, fl_std = _stats(flow_iat_us)

    return {
        "duration": duration_us,
        "total_fiat": float(fwd_iat_us.sum()),
        "total_biat": float(bwd_iat_us.sum()),
        "min_fiat": fiat_min, "max_fiat": fiat_max, "mean_fiat": fiat_mean,
        "min_biat": biat_min, "max_biat": biat_max, "mean_biat": biat_mean,
        "min_active": act_min, "mean_active": act_mean, "max_active": act_max, "std_active": act_std,
        "min_idle": idl_min, "mean_idle": idl_mean, "max_idle": idl_max, "std_idle": idl_std,
        "flowPktsPerSecond": pkts_per_s,
        "flowBytesPerSecond": bytes_per_s,
        "min_flowiat": fl_min, "max_flowiat": fl_max, "mean_flowiat": fl_mean, "std_flowiat": fl_std,
    }


def to_row(feat: dict[str, float], schema: list[str] | None = None) -> np.ndarray:
    """Order a feature dict into the 1-D vector the classifier expects."""
    schema = schema or FEATURE_NAMES
    return np.array([feat.get(k, 0.0) for k in schema], dtype=np.float64)
