"""Offline pcap classifier: filter by MAC, window into flows, predict each.

Use this to validate the pipeline against your existing capture.pcapng
before going live. It also doubles as a feature-distribution sanity check
(--dump-features writes the extracted feature matrix to CSV).

Usage:
    python -m pipeline.classify_pcap --pcap capture.pcapng --mac AA:BB:CC:DD:EE:FF
    python -m pipeline.classify_pcap --pcap capture.pcapng --list-macs
"""

from __future__ import annotations
import argparse
import csv
from collections import Counter
from pathlib import Path

from .flow_aggregator import WindowedFlowAggregator, auto_extract, iter_pcap
from .iscx_features import extract


def list_macs(pcap_path: Path, top_n: int = 20) -> None:
    """Inventory the busiest MACs in a capture so you know what to target."""
    counter: Counter[str] = Counter()
    for pkt in iter_pcap(str(pcap_path)):
        info = auto_extract(pkt)
        if info is None:
            continue
        _, length, src, dst = info
        counter[src.lower()] += length
        counter[dst.lower()] += length
    print(f"Top {top_n} MACs by total bytes seen (src+dst):")
    for mac, total in counter.most_common(top_n):
        print(f"  {mac}  {total:>12,} bytes")


def classify(pcap_path: Path, mac: str, window_s: float,
             min_packets: int, dump_features: Path | None,
             per_peer: bool = False) -> None:
    from .classifier import FlowClassifier  # lazy: needs trained artifacts

    clf = FlowClassifier()
    print(f"Loaded model. Classes: {clf.classes}")
    print(f"Feature schema ({len(clf.feature_names)}): {clf.feature_names}")
    mode = "per-peer" if per_peer else "all-peers merged"
    print(f"Target MAC: {mac.lower()} | window: {window_s:.0f}s | "
          f"min_pkts: {min_packets} | mode: {mode}")
    print("-" * 80)

    agg = WindowedFlowAggregator(target_mac=mac, window_s=window_s,
                                 min_packets=min_packets, per_peer=per_peer)
    label_counts: Counter[str] = Counter()
    feature_rows: list[dict] = []

    def emit(flows):
        for flow in flows:
            label, proba = clf.predict_flow(flow)
            label_counts[label] += 1
            proba_str = ""
            if proba is not None:
                proba_str = "  " + " ".join(
                    f"{c}={p:.2f}" for c, p in zip(clf.classes, proba)
                )
            print(f"[{flow.window_start:.1f}-{flow.window_end:.1f}] "
                  f"peer={flow.peer_mac}  pkts={len(flow.packets):4d}  "
                  f"→ {label}{proba_str}")
            if dump_features is not None:
                row = extract(flow.packets)
                row["_predicted"] = label
                row["_peer"] = flow.peer_mac
                row["_window_start"] = flow.window_start
                feature_rows.append(row)

    for pkt in iter_pcap(str(pcap_path)):
        info = auto_extract(pkt)
        if info is None:
            continue
        emit(agg.add_packet(*info))
    emit(agg.flush())

    print("-" * 80)
    print(f"Total flows classified: {sum(label_counts.values())}")
    for label, n in label_counts.most_common():
        print(f"  {label:>12}: {n}")

    if dump_features is not None and feature_rows:
        fieldnames = list(feature_rows[0].keys())
        with open(dump_features, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=fieldnames)
            w.writeheader()
            w.writerows(feature_rows)
        print(f"Wrote {len(feature_rows)} feature rows → {dump_features}")


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--pcap", required=True, type=Path)
    p.add_argument("--mac", help="Target MAC address (e.g. aa:bb:cc:dd:ee:ff)")
    p.add_argument("--list-macs", action="store_true",
                   help="Print the busiest MACs in the capture and exit")
    p.add_argument("--window", type=float, default=15.0,
                   help="Tumbling window in seconds (match your training window; default 15)")
    p.add_argument("--min-packets", type=int, default=4,
                   help="Skip flows with fewer than N packets (default 4)")
    p.add_argument("--per-peer", action="store_true",
                   help="Emit one prediction per (target, peer) instead of one "
                        "per window across all peers (default: merged)")
    p.add_argument("--dump-features", type=Path, default=None,
                   help="Optional path to write per-flow features as CSV (debug)")
    return p.parse_args()


if __name__ == "__main__":
    args = parse_args()
    if args.list_macs:
        list_macs(args.pcap)
    else:
        if not args.mac:
            raise SystemExit("--mac is required (or pass --list-macs to discover)")
        classify(args.pcap, args.mac, args.window, args.min_packets,
                 args.dump_features, per_peer=args.per_peer)
