"""Smoke test: walk capture.pcapng, aggregate per target MAC, run the
ISCX feature extractor on each emitted flow window. Verifies the
extraction pipeline end-to-end without needing a trained model.
"""

from __future__ import annotations
from pathlib import Path

from .flow_aggregator import WindowedFlowAggregator, auto_extract, iter_pcap
from .iscx_features import extract, FEATURE_NAMES


def main(pcap: Path, mac: str, window_s: float = 15.0) -> None:
    agg = WindowedFlowAggregator(target_mac=mac, window_s=window_s, min_packets=4)
    flows_seen = 0
    samples = []

    def handle(flows):
        nonlocal flows_seen
        for flow in flows:
            flows_seen += 1
            f = extract(flow.packets)
            if len(samples) < 3:
                samples.append((flow, f))

    for pkt in iter_pcap(str(pcap)):
        info = auto_extract(pkt)
        if info is None:
            continue
        handle(agg.add_packet(*info))
    handle(agg.flush())

    print(f"Total flow windows for MAC {mac}: {flows_seen}")
    print(f"Schema ({len(FEATURE_NAMES)}): {FEATURE_NAMES}")
    print()
    for flow, f in samples:
        print(f"--- window [{flow.window_start:.1f}-{flow.window_end:.1f}] "
              f"peer={flow.peer_mac}  pkts={len(flow.packets)}")
        for k in FEATURE_NAMES:
            print(f"    {k:>20s} = {f[k]:.3f}")
        print()


if __name__ == "__main__":
    import sys
    main(Path(sys.argv[1]), sys.argv[2],
         float(sys.argv[3]) if len(sys.argv) > 3 else 15.0)
