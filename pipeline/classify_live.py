"""Live monitor-mode classifier.

Sniffs an interface in monitor mode, filters by MAC, windows packets,
and prints a prediction every time a window closes.

You generally need root (or CAP_NET_RAW + CAP_NET_ADMIN) to sniff. On
Linux: put the interface into monitor mode first, e.g.

    sudo airmon-ng start wlan0       # creates wlan0mon
    sudo python -m pipeline.classify_live --iface wlan0mon --mac aa:bb:cc:dd:ee:ff

On macOS: monitor mode is finicky; airport sniff or tcpdump -I may be
easier than scapy directly. If sniffing fails, capture to a rotating
pcap with tcpdump and pipe it to classify_pcap.py.

Press Ctrl-C to stop and flush the final partial window.
"""

from __future__ import annotations
import argparse
import signal
import sys
from collections import Counter

from .flow_aggregator import WindowedFlowAggregator, auto_extract


def run(iface: str, mac: str, window_s: float, min_packets: int,
        bpf: str | None, per_peer: bool = False, monitor: bool = True) -> None:
    # macOS native BPF doesn't support monitor mode — route through libpcap.
    from scapy.config import conf
    if monitor:
        conf.use_pcap = True
    from scapy.all import sniff  # local import: heavy
    from .classifier import FlowClassifier

    clf = FlowClassifier()
    mode = "per-peer" if per_peer else "all-peers merged"
    print(f"Loaded model. Classes: {clf.classes}")
    print(f"Listening on {iface} | target {mac.lower()} | "
          f"window {window_s:.0f}s | min_pkts {min_packets} | mode: {mode}")
    if bpf:
        print(f"BPF filter: {bpf}")
    print("-" * 80, flush=True)

    agg = WindowedFlowAggregator(target_mac=mac, window_s=window_s,
                                 min_packets=min_packets, per_peer=per_peer)
    counts: Counter[str] = Counter()

    def on_packet(pkt):
        info = auto_extract(pkt)
        if info is None:
            return
        for flow in agg.add_packet(*info):
            label, proba = clf.predict_flow(flow)
            counts[label] += 1
            proba_str = ""
            if proba is not None:
                proba_str = "  " + " ".join(
                    f"{c}={p:.2f}" for c, p in zip(clf.classes, proba)
                )
            print(f"[{flow.window_start:.1f}-{flow.window_end:.1f}] "
                  f"peer={flow.peer_mac}  pkts={len(flow.packets):4d}  "
                  f"→ {label}{proba_str}", flush=True)

    def shutdown(signum, frame):
        print("\n-- shutting down, flushing final window --", flush=True)
        for flow in agg.flush():
            label, _ = clf.predict_flow(flow)
            counts[label] += 1
            print(f"[final] peer={flow.peer_mac} pkts={len(flow.packets)} → {label}",
                  flush=True)
        print("-" * 80, flush=True)
        for label, n in counts.most_common():
            print(f"  {label:>12}: {n}")
        sys.exit(0)

    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGTERM, shutdown)

    sniff(iface=iface, prn=on_packet, store=False, filter=bpf, monitor=True)


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--iface", required=True, help="Interface in monitor mode (e.g. wlan0mon)")
    p.add_argument("--mac", required=True, help="Target MAC address")
    p.add_argument("--window", type=float, default=15.0,
                   help="Tumbling window in seconds (match training; default 15)")
    p.add_argument("--min-packets", type=int, default=4,
                   help="Skip flows with fewer than N packets (default 4)")
    p.add_argument("--bpf", default=None,
                   help="Optional BPF filter (e.g. 'wlan addr1 aa:bb:cc:dd:ee:ff or "
                        "wlan addr2 aa:bb:cc:dd:ee:ff') to reduce kernel→userspace traffic")
    p.add_argument("--per-peer", action="store_true",
                   help="Emit one prediction per (target, peer) instead of merging "
                        "all peers into one prediction per window (default: merged)")
    return p.parse_args()


if __name__ == "__main__":
    args = parse_args()
    run(args.iface, args.mac, args.window, args.min_packets, args.bpf,
        per_peer=args.per_peer)
