"""Web UI: live MAC discovery + per-MAC VPN/Non-VPN classification.

Two capture sources:
  - Live monitor mode:   --iface wlan0mon  [--monitor]
  - PCAP replay (demo):  --pcap capture.pcapng  [--speed 5]

Both feed a shared State that:
  1. Counts packets/bytes per MAC for the discovery list.
  2. If a target MAC is selected, runs the 23-feature classifier
     over tumbling windows and stores predictions for the UI.

Run:
    python -m pipeline.web.server --pcap capture.pcapng --speed 10
    sudo python -m pipeline.web.server --iface wlan0mon --monitor
"""

from __future__ import annotations
import argparse
import threading
import time
from collections import defaultdict, deque
from pathlib import Path

from flask import Flask, jsonify, request, send_from_directory


REPO_ROOT = Path(__file__).resolve().parent.parent.parent
DIST_DIR = REPO_ROOT / "web" / "dist"

from ..flow_aggregator import WindowedFlowAggregator, auto_extract, iter_pcap_tuples
from ..oui import lookup as oui_lookup




# ---------- shared state ----------

class State:
    def __init__(self, window_s: float, min_packets: int, per_peer: bool = False):
        self.lock = threading.Lock()
        self.mac_stats: dict[str, dict] = defaultdict(
            lambda: {"pkts": 0, "bytes": 0, "last_ts": 0.0}
        )
        self.target_mac: str | None = None
        self.aggregator: WindowedFlowAggregator | None = None
        self.window_s = window_s
        self.min_packets = min_packets
        self.per_peer = per_peer
        self.predictions: deque = deque(maxlen=200)
        self.classifier = None
        self.running = False
        self.source_descr = ""
        self.start_wall = time.time()

    def set_classifier(self, clf) -> None:
        self.classifier = clf

    def on_packet(self, ts: float, length: int, src: str, dst: str) -> None:
        with self.lock:
            for mac in (src, dst):
                if not mac:
                    continue
                m = mac.lower()
                if m == "ff:ff:ff:ff:ff:ff":
                    continue
                s = self.mac_stats[m]
                s["pkts"] += 1
                s["bytes"] += length
                s["last_ts"] = ts
            agg = self.aggregator
            clf = self.classifier
        if agg is None or clf is None:
            return
        flows = agg.add_packet(ts, length, src, dst)
        if not flows:
            return
        for flow in flows:
            label, proba = clf.predict_flow(flow)
            # In merged mode peer_mac is a synthetic "*(N peers)" tag, not a MAC.
            is_merged = flow.peer_mac.startswith("*")
            pred = {
                "window_start": flow.window_start,
                "window_end": flow.window_end,
                "peer": flow.peer_mac,
                "peer_vendor": "" if is_merged else oui_lookup(flow.peer_mac),
                "merged": is_merged,
                "pkts": len(flow.packets),
                "label": label,
                "proba": dict(zip(clf.classes, proba.tolist()))
                if proba is not None else {},
            }
            with self.lock:
                # If the user switched targets between flow-emit and now,
                # `agg` is stale — drop the prediction so we don't pollute
                # the new target's window list.
                if self.aggregator is agg:
                    self.predictions.append(pred)

    def set_target(self, mac: str | None) -> None:
        with self.lock:
            self.target_mac = mac
            self.aggregator = (
                WindowedFlowAggregator(mac, window_s=self.window_s,
                                       min_packets=self.min_packets,
                                       per_peer=self.per_peer)
                if mac else None
            )
            self.predictions.clear()

    def snapshot_macs(self, top_n: int = 100) -> list[dict]:
        now = time.time()
        with self.lock:
            items = [
                {
                    "mac": mac,
                    "vendor": oui_lookup(mac),
                    "pkts": s["pkts"],
                    "bytes": s["bytes"],
                    "last_seen_ago": max(0.0, (self._now_relative() - s["last_ts"])),
                }
                for mac, s in self.mac_stats.items()
            ]
        items.sort(key=lambda x: x["bytes"], reverse=True)
        return items[:top_n]

    def _now_relative(self) -> float:
        # In replay mode we feed packet timestamps; in live mode it's wall clock.
        # For the UI we just compare against the most-recent ts seen, so use
        # the max last_ts as "now". This keeps last_seen_ago sensible.
        last = max((s["last_ts"] for s in self.mac_stats.values()), default=0.0)
        return last or time.time()

    def predictions_snapshot(self) -> tuple[list[dict], dict[str, int]]:
        with self.lock:
            preds = list(self.predictions)
        counts: dict[str, int] = defaultdict(int)
        for p in preds:
            counts[p["label"]] += 1
        return preds, dict(counts)


# ---------- capture sources ----------

def run_live(state: State, iface: str, monitor: bool, bpf: str | None) -> None:
    # On macOS scapy talks to BPF natively, which can't do monitor mode.
    # Flipping use_pcap routes through libpcap (ships with Wireshark and is
    # in /usr/lib on macOS by default) which does support it.
    from scapy.config import conf
    if monitor:
        conf.use_pcap = True
    from scapy.all import sniff
    state.running = True
    state.source_descr = f"live: {iface}" + (" (monitor)" if monitor else "")
    print(f"[capture] live sniff iface={iface} monitor={monitor} "
          f"bpf={bpf!r} use_pcap={conf.use_pcap}")

    def cb(pkt):
        info = auto_extract(pkt)
        if info is not None:
            state.on_packet(*info)

    try:
        sniff(iface=iface, prn=cb, store=False, monitor=monitor, filter=bpf)
    except Exception as e:
        state.running = False
        print(f"[capture] live sniff failed: {e}")
        if "libpcap" in str(e).lower() or "use_pcap" in str(e).lower():
            print("[capture] hint: install libpcap "
                  "(macOS: comes with Wireshark; or `brew install libpcap`)")
        raise


SLEEP_THRESHOLD_S = 0.005  # only honor pacing gaps >= 5 ms; smaller gaps are processed inline


def run_replay(state: State, pcap: Path, speed: float) -> None:
    """Stream packets out of a pcap at speed× wall-clock.

    Earlier versions called time.sleep() per packet, which blew CPU on
    bursty captures: at 50× a 100 µs gap becomes a 2 µs sleep, and
    Python's per-iter overhead (math, syscall, GIL release) ate a core.
    Now we compute one absolute target_wall per packet and only sleep
    when we're ahead of schedule by at least SLEEP_THRESHOLD_S.
    """
    state.running = True
    state.source_descr = f"replay: {pcap.name} @ {speed}×"
    print(f"[capture] pcap replay path={pcap} speed={speed}×")
    t0_pcap: float | None = None
    t0_wall: float | None = None
    n = 0
    for ts, length, src, dst in iter_pcap_tuples(str(pcap)):
        if t0_pcap is None:
            t0_pcap = ts
            t0_wall = time.time()
        target_wall = (ts - t0_pcap) / speed + t0_wall
        delay = target_wall - time.time()
        if delay > SLEEP_THRESHOLD_S:
            time.sleep(delay)
        state.on_packet(ts, length, src, dst)
        n += 1
    state.running = False
    print(f"[capture] replay finished after {n} usable packets")


# ---------- Flask app ----------

_BUILD_HINT = (
    "<pre style='font-family:ui-monospace,monospace;padding:24px;color:#c9d1d9;"
    "background:#0d1117;line-height:1.6'>"
    "Web UI not built yet.\n\n"
    "<b>One-time build:</b>\n"
    "  cd web &amp;&amp; npm install &amp;&amp; npm run build\n"
    "  # then refresh this page\n\n"
    "<b>Dev mode (hot reload):</b>\n"
    "  cd web &amp;&amp; npm install\n"
    "  npm run dev   # http://localhost:5173, /api proxied here\n"
    "</pre>"
)


def make_app(state: State) -> Flask:
    # static_url_path='' makes Flask serve files from web/dist/ at the root,
    # so Vite's <script src='/assets/index-xxxx.js'> resolves directly.
    app = Flask(
        __name__,
        static_folder=str(DIST_DIR) if DIST_DIR.exists() else None,
        static_url_path="",
    )

    @app.get("/")
    def index():
        idx = DIST_DIR / "index.html"
        if idx.exists():
            return send_from_directory(DIST_DIR, "index.html")
        return _BUILD_HINT

    @app.get("/api/macs")
    def api_macs():
        return jsonify({
            "macs": state.snapshot_macs(),
            "target": state.target_mac,
            "running": state.running,
            "source": state.source_descr,
            "window_s": state.window_s,
        })

    @app.post("/api/target")
    def api_set_target():
        data = request.get_json(silent=True) or {}
        mac = data.get("mac")
        if mac is not None:
            mac = str(mac).strip().lower() or None
        state.set_target(mac)
        return jsonify({"target": state.target_mac})

    @app.get("/api/predictions")
    def api_predictions():
        preds, counts = state.predictions_snapshot()
        return jsonify({"predictions": preds, "counts": counts})

    return app


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__)
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--iface", help="Interface to sniff (live mode)")
    src.add_argument("--pcap", type=Path, help="PCAP/PCAPNG to replay")
    p.add_argument("--monitor", action="store_true",
                   help="Set monitor mode on the interface (live mode only)")
    p.add_argument("--bpf", default=None, help="Optional BPF filter for live mode")
    p.add_argument("--speed", type=float, default=1.0,
                   help="PCAP replay speed multiplier (default 1×)")
    p.add_argument("--window", type=float, default=15.0,
                   help="Tumbling window in seconds (default 15)")
    p.add_argument("--min-packets", type=int, default=4)
    p.add_argument("--per-peer", action="store_true",
                   help="Emit one prediction per (target, peer) instead of "
                        "merging all peer traffic into one prediction per "
                        "window (default: merged, much cleaner UI)")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8000)
    return p.parse_args()


def main() -> None:
    args = parse_args()
    state = State(window_s=args.window, min_packets=args.min_packets,
                  per_peer=args.per_peer)

    from ..classifier import FlowClassifier
    state.set_classifier(FlowClassifier())
    print(f"[model] classes: {state.classifier.classes}")
    print(f"[model] features: {len(state.classifier.feature_names)}")

    if args.pcap:
        t = threading.Thread(target=run_replay, args=(state, args.pcap, args.speed),
                             daemon=True, name="capture-replay")
    else:
        t = threading.Thread(target=run_live,
                             args=(state, args.iface, args.monitor, args.bpf),
                             daemon=True, name="capture-live")
    t.start()

    app = make_app(state)
    print(f"[web] http://{args.host}:{args.port}")
    app.run(host=args.host, port=args.port, threaded=True, debug=False)


if __name__ == "__main__":
    main()
