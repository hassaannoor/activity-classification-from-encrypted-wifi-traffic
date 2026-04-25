"""Flow aggregation + Scapy adapter.

Groups packets per (target_mac, peer_mac) into fixed-length windows.
Why tumbling windows: ISCXVPN2016's TimeBasedFeatures CSVs are
generated per fixed window (15s / 30s / 60s / 120s variants), so we
match that during inference.
"""

from __future__ import annotations
from dataclasses import dataclass, field
from typing import Iterable
from .iscx_features import Packet


def _normalize_mac(m: str | None) -> str | None:
    if not m:
        return None
    return m.lower()


@dataclass
class CompletedFlow:
    target_mac: str
    peer_mac: str
    window_start: float
    window_end: float
    packets: list[Packet] = field(default_factory=list)


class WindowedFlowAggregator:
    """Tumbling-window flow aggregator.

    By default emits ONE flow per window covering all of the target's
    traffic regardless of peer. Set per_peer=True to emit one flow per
    (target, peer) pair instead — useful for diagnostics, but makes the
    UI noisy because chatty devices produce many predictions per window.

    Drive it by calling add_packet() per packet. It returns any flow
    windows that just completed. Call flush() at end-of-stream.
    """

    def __init__(self, target_mac: str, window_s: float = 15.0,
                 min_packets: int = 4, per_peer: bool = False):
        self.target_mac = _normalize_mac(target_mac)
        if not self.target_mac:
            raise ValueError("target_mac is required")
        self.window_s = float(window_s)
        # Skip emitting flows with too few packets — they yield degenerate features
        self.min_packets = int(min_packets)
        self.per_peer = bool(per_peer)
        self.window_start: float | None = None
        # Always bucket by peer internally so per-peer mode is just a different emit.
        self.buffers: dict[str, list[Packet]] = {}

    def add_packet(self, ts: float, length: int, src: str, dst: str) -> list[CompletedFlow]:
        src = _normalize_mac(src)
        dst = _normalize_mac(dst)
        if src == self.target_mac:
            forward, peer = True, dst
        elif dst == self.target_mac:
            forward, peer = False, src
        else:
            return []
        if peer is None:
            return []

        emitted: list[CompletedFlow] = []
        if self.window_start is None:
            self.window_start = ts

        # Roll forward as many windows as needed if this packet is far ahead.
        while ts - self.window_start >= self.window_s:
            emitted.extend(self._emit_current())
            self.window_start += self.window_s

        self.buffers.setdefault(peer, []).append(Packet(ts, length, forward))
        return emitted

    def _emit_current(self) -> list[CompletedFlow]:
        ws = self.window_start or 0.0
        we = ws + self.window_s
        if self.per_peer:
            out = [
                CompletedFlow(self.target_mac, peer, ws, we, pkts)
                for peer, pkts in self.buffers.items()
                if len(pkts) >= self.min_packets
            ]
        else:
            # Merge all peer buffers into a single window-wide flow.
            merged: list[Packet] = []
            for pkts in self.buffers.values():
                merged.extend(pkts)
            merged.sort(key=lambda p: p.ts)
            n_peers = sum(1 for v in self.buffers.values() if v)
            out = (
                [CompletedFlow(self.target_mac, f"*({n_peers} peers)",
                               ws, we, merged)]
                if len(merged) >= self.min_packets else []
            )
        self.buffers.clear()
        return out

    def flush(self) -> list[CompletedFlow]:
        if self.window_start is None:
            return []
        out = self._emit_current()
        self.window_start = None
        return out


# ---------- Scapy / 802.11 adapters ----------

def dot11_extract(pkt) -> tuple[float, int, str, str] | None:
    """Extract (timestamp, length, src_mac, dst_mac) from a scapy 802.11 packet.

    Returns None if the frame doesn't carry the addresses we need.
    addr2 = transmitter (source), addr1 = receiver (destination).
    """
    from scapy.layers.dot11 import Dot11
    if not pkt.haslayer(Dot11):
        return None
    d = pkt[Dot11]
    src, dst = d.addr2, d.addr1
    if not src or not dst:
        return None
    # Filter broadcast/multicast destinations early — not useful for per-MAC flows
    if dst.lower() == "ff:ff:ff:ff:ff:ff":
        return None
    return float(pkt.time), len(pkt), src, dst


def ether_extract(pkt) -> tuple[float, int, str, str] | None:
    """Same shape, for plain Ethernet captures (non-monitor)."""
    from scapy.layers.l2 import Ether
    if not pkt.haslayer(Ether):
        return None
    e = pkt[Ether]
    src, dst = e.src, e.dst
    if not src or not dst:
        return None
    if dst.lower() == "ff:ff:ff:ff:ff:ff":
        return None
    return float(pkt.time), len(pkt), src, dst


def auto_extract(pkt) -> tuple[float, int, str, str] | None:
    """Try Dot11 first (monitor mode), fall back to Ethernet."""
    info = dot11_extract(pkt)
    if info is not None:
        return info
    return ether_extract(pkt)


def iter_pcap(path: str) -> Iterable:
    """Yield scapy packets from a pcap/pcapng file.
    Slow — only use for paths that need full layer dissection. For the
    hot extraction path (timestamp/length/MAC) prefer iter_pcap_tuples.
    """
    from scapy.utils import PcapReader
    with PcapReader(path) as rdr:
        for pkt in rdr:
            yield pkt


def iter_pcap_tuples(path: str) -> Iterable[tuple[float, int, str, str]]:
    """Fast iterator: yields (ts, length, src, dst) directly.

    Bypasses scapy's per-frame Packet construction (which dominates CPU
    on 802.11 captures) by parsing radiotap + MAC headers as raw bytes.
    Drops broadcast destinations and frames without an addr2.
    """
    from .fast_pcap import iter_pcap_fast
    yield from iter_pcap_fast(path)
