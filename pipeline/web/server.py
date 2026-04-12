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
import json
import threading
import time
from collections import defaultdict, deque
from pathlib import Path

from flask import Flask, Response, jsonify, request

from ..flow_aggregator import WindowedFlowAggregator, auto_extract, iter_pcap
from ..oui import lookup as oui_lookup


INDEX_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>Live VPN/Non-VPN Classifier</title>
<style>
  :root {
    --bg: #0d1117; --panel: #161b22; --border: #30363d;
    --fg: #c9d1d9; --muted: #8b949e; --accent: #58a6ff;
    --vpn: #f78166; --nonvpn: #56d364;
  }
  * { box-sizing: border-box; }
  html, body { margin: 0; padding: 0; height: 100%; background: var(--bg); color: var(--fg);
    font-family: -apple-system, BlinkMacSystemFont, "SF Mono", Menlo, monospace; font-size: 13px; }
  header { padding: 10px 16px; border-bottom: 1px solid var(--border); display: flex; gap: 16px;
    align-items: center; background: var(--panel); }
  header h1 { margin: 0; font-size: 14px; font-weight: 600; }
  header .status { color: var(--muted); }
  header .status .dot { display: inline-block; width: 8px; height: 8px; border-radius: 50%;
    margin-right: 6px; vertical-align: middle; }
  .dot.on { background: #56d364; box-shadow: 0 0 6px #56d364; }
  .dot.off { background: #f85149; }
  main { display: grid; grid-template-columns: 380px 1fr; height: calc(100vh - 41px); }
  section { padding: 12px 16px; overflow: auto; }
  section.left { border-right: 1px solid var(--border); }
  h2 { font-size: 12px; font-weight: 600; color: var(--muted); margin: 0 0 8px;
    text-transform: uppercase; letter-spacing: 0.05em; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th, td { text-align: left; padding: 5px 8px; border-bottom: 1px solid var(--border); }
  th { color: var(--muted); font-weight: 500; position: sticky; top: 0; background: var(--bg); }
  tr.mac-row { cursor: pointer; }
  tr.mac-row:hover { background: var(--panel); }
  tr.mac-row.selected { background: rgba(88,166,255,0.15); }
  tr.mac-row.selected td:first-child { border-left: 2px solid var(--accent); padding-left: 6px; }
  td.mac { font-family: ui-monospace, monospace; }
  td.num { text-align: right; color: var(--muted); }
  .vendor { font-weight: 600; display: block;
    white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
    max-width: 220px; }
  .vendor.priv { color: var(--muted); font-style: italic; font-weight: 400; }
  .submac { display: block; font-family: ui-monospace, monospace;
    font-size: 11px; color: var(--muted); }
  .pred-row { display: grid;
    grid-template-columns: 110px 170px 60px 1fr 70px;
    gap: 8px; padding: 6px 0; border-bottom: 1px solid var(--border);
    font-size: 12px; align-items: center; }
  .pred-row .label { font-weight: 600; }
  .pred-row .label.VPN { color: var(--vpn); }
  .pred-row .label[data-l="Non-VPN"] { color: var(--nonvpn); }
  .pred-row .bar { height: 6px; background: var(--border); border-radius: 3px; overflow: hidden; }
  .pred-row .bar > span { display: block; height: 100%; background: var(--accent); }
  .summary { display: flex; gap: 16px; margin: 12px 0; }
  .summary .box { flex: 1; background: var(--panel); border: 1px solid var(--border);
    border-radius: 6px; padding: 10px; }
  .summary .box .n { font-size: 22px; font-weight: 600; }
  .summary .box .lbl { color: var(--muted); font-size: 11px; text-transform: uppercase; }
  .summary .box.vpn .n { color: var(--vpn); }
  .summary .box.nonvpn .n { color: var(--nonvpn); }
  button.clear { background: transparent; border: 1px solid var(--border); color: var(--muted);
    padding: 4px 10px; border-radius: 4px; font-size: 11px; cursor: pointer; }
  button.clear:hover { color: var(--fg); border-color: var(--accent); }
  .empty { color: var(--muted); padding: 20px; text-align: center; font-style: italic; }
  .target { font-family: ui-monospace, monospace; color: var(--accent); }
</style>
</head>
<body>
<header>
  <h1>Live VPN/Non-VPN Classifier</h1>
  <div class="status">
    <span id="status-dot" class="dot off"></span>
    <span id="status-text">connecting…</span>
  </div>
  <div class="status" id="source"></div>
</header>
<main>
  <section class="left">
    <h2>Devices (busiest first)</h2>
    <table>
      <thead><tr><th>Vendor / MAC</th><th class="num">Packets</th><th class="num">KB</th><th class="num">last</th></tr></thead>
      <tbody id="mac-tbody"></tbody>
    </table>
  </section>
  <section class="right">
    <div style="display:flex; align-items:center; justify-content:space-between;">
      <h2>Target: <span id="target" class="target">— none —</span>
        <span id="target-vendor" class="vendor" style="margin-left:6px"></span></h2>
      <button class="clear" id="clear-btn" style="display:none">Clear target</button>
    </div>
    <div class="summary">
      <div class="box vpn"><div class="n" id="cnt-vpn">0</div><div class="lbl">VPN windows</div></div>
      <div class="box nonvpn"><div class="n" id="cnt-nv">0</div><div class="lbl">Non-VPN windows</div></div>
      <div class="box"><div class="n" id="cnt-total">0</div><div class="lbl">total flows</div></div>
    </div>
    <h2>Recent windows</h2>
    <div id="preds"></div>
  </section>
</main>
<script>
let selected = null;
const rowsByMac = new Map();
let hoveringMacs = false;

function fmtBytes(n) {
  if (n < 1024) return n + " B";
  if (n < 1024*1024) return (n/1024).toFixed(1);
  return (n/1024/1024).toFixed(1) + "M";
}

function buildRow(mac) {
  const tr = document.createElement('tr');
  tr.className = 'mac-row';
  tr.dataset.mac = mac;
  tr.innerHTML = `<td>
      <span class="vendor"></span>
      <span class="submac"></span>
    </td>
    <td class="num pkts"></td>
    <td class="num bytes"></td>
    <td class="num last"></td>`;
  return tr;
}

function updateRow(tr, m) {
  const isPriv = m.vendor === 'Random' || m.vendor === 'Multicast'
              || m.vendor === 'Unknown' || !m.vendor;
  const ven = tr.querySelector('.vendor');
  ven.className = 'vendor' + (isPriv ? ' priv' : '');
  ven.textContent = m.vendor || 'Unknown';
  ven.title = m.vendor || 'Unknown';
  tr.querySelector('.submac').textContent = m.mac;
  tr.querySelector('.pkts').textContent = m.pkts.toLocaleString();
  tr.querySelector('.bytes').textContent = fmtBytes(m.bytes);
  tr.querySelector('.last').textContent = m.last_seen_ago.toFixed(1) + 's';
  tr.classList.toggle('selected', m.mac === selected);
}

async function refreshMacs() {
  // Don't reorder rows under a hovering cursor — that's how clicks land on the wrong MAC.
  if (hoveringMacs) return;
  let j;
  try {
    const r = await fetch('/api/macs');
    j = await r.json();
  } catch (e) {
    document.getElementById('status-dot').className = 'dot off';
    document.getElementById('status-text').textContent = 'disconnected';
    return;
  }
  document.getElementById('status-dot').className = 'dot ' + (j.running ? 'on' : 'off');
  document.getElementById('status-text').textContent = j.running ? 'capturing' : 'stopped';
  document.getElementById('source').textContent = j.source || '';
  selected = j.target;
  document.getElementById('target').textContent = selected || '— none —';
  const selRow = j.macs.find(x => x.mac === selected);
  document.getElementById('target-vendor').textContent =
    selRow ? `(${selRow.vendor || 'Unknown'})` : '';
  document.getElementById('clear-btn').style.display = selected ? '' : 'none';

  const tbody = document.getElementById('mac-tbody');
  const seen = new Set();
  let prev = null;
  for (const m of j.macs) {
    seen.add(m.mac);
    let tr = rowsByMac.get(m.mac);
    if (!tr) {
      tr = buildRow(m.mac);
      rowsByMac.set(m.mac, tr);
    }
    updateRow(tr, m);
    // Move into position only if it's not already there.
    const expectedNext = prev ? prev.nextSibling : tbody.firstChild;
    if (tr !== expectedNext) {
      if (prev) prev.after(tr);
      else tbody.prepend(tr);
    }
    prev = tr;
  }
  // Drop rows for MACs no longer in the list.
  for (const [mac, tr] of rowsByMac) {
    if (!seen.has(mac)) { tr.remove(); rowsByMac.delete(mac); }
  }
}

async function setTarget(mac) {
  // Optimistic UI: update highlight + target label immediately so the
  // click feels instant even while refresh is paused on hover.
  selected = mac;
  for (const [m, tr] of rowsByMac) tr.classList.toggle('selected', m === mac);
  document.getElementById('target').textContent = mac || '— none —';
  document.getElementById('clear-btn').style.display = mac ? '' : 'none';
  await fetch('/api/target', {
    method: 'POST',
    headers: {'Content-Type':'application/json'},
    body: JSON.stringify({mac})
  });
  refreshPreds();
}

document.getElementById('clear-btn').addEventListener('click', () => setTarget(null));

// Event delegation: one handler that always reads the MAC from the *current* DOM,
// immune to stale closures. Combined with diff-update, the right MAC is always
// selected even if the list reorders.
const macTbody = document.getElementById('mac-tbody');
macTbody.addEventListener('click', (e) => {
  const tr = e.target.closest('tr.mac-row');
  if (tr && tr.dataset.mac) setTarget(tr.dataset.mac);
});
macTbody.addEventListener('mouseenter', () => { hoveringMacs = true; });
macTbody.addEventListener('mouseleave', () => { hoveringMacs = false; });

async function refreshPreds() {
  try {
    const r = await fetch('/api/predictions');
    const j = await r.json();
    document.getElementById('cnt-vpn').textContent = j.counts.VPN || 0;
    document.getElementById('cnt-nv').textContent = j.counts['Non-VPN'] || 0;
    document.getElementById('cnt-total').textContent = j.predictions.length;
    const preds = document.getElementById('preds');
    if (!selected) {
      preds.innerHTML = '<div class="empty">Select a MAC to begin classification.</div>';
      return;
    }
    if (!j.predictions.length) {
      preds.innerHTML = '<div class="empty">Waiting for the first window to close…</div>';
      return;
    }
    preds.innerHTML = '';
    for (const p of j.predictions.slice().reverse()) {
      const ws = new Date(p.window_start * 1000).toLocaleTimeString();
      const vpnP = (p.proba && p.proba.VPN) || 0;
      const div = document.createElement('div');
      div.className = 'pred-row';
      let peerCell;
      if (p.merged) {
        peerCell = `<span class="vendor priv" title="all peers merged">${p.peer}</span>`;
      } else {
        const peerVendor = p.peer_vendor || 'Unknown';
        const dim = (peerVendor === 'Random' || peerVendor === 'Unknown') ? ' priv' : '';
        peerCell = `<span class="vendor${dim}" title="${peerVendor}">${peerVendor}</span>
                    <span class="submac">${p.peer}</span>`;
      }
      div.innerHTML = `
        <div>${ws}</div>
        <div>${peerCell}</div>
        <div class="num">${p.pkts}</div>
        <div class="bar"><span style="width:${(vpnP*100).toFixed(0)}%"></span></div>
        <div class="label" data-l="${p.label}">${p.label}</div>`;
      preds.appendChild(div);
    }
  } catch (e) { /* ignore */ }
}

setInterval(refreshMacs, 1500);
setInterval(refreshPreds, 1000);
refreshMacs();
refreshPreds();
</script>
</body>
</html>
"""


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
    from scapy.all import sniff  # noqa: F401  ensure scapy import errors surface
    state.running = True
    state.source_descr = f"live: {iface}" + (" (monitor)" if monitor else "")
    print(f"[capture] live sniff iface={iface} monitor={monitor} bpf={bpf!r}")

    def cb(pkt):
        info = auto_extract(pkt)
        if info is not None:
            state.on_packet(*info)

    from scapy.all import sniff as _sniff
    _sniff(iface=iface, prn=cb, store=False, monitor=monitor, filter=bpf)


def run_replay(state: State, pcap: Path, speed: float) -> None:
    state.running = True
    state.source_descr = f"replay: {pcap.name} @ {speed}×"
    print(f"[capture] pcap replay path={pcap} speed={speed}×")
    last_pkt_ts: float | None = None
    last_real_ts: float | None = None
    n = 0
    for pkt in iter_pcap(str(pcap)):
        info = auto_extract(pkt)
        if info is None:
            continue
        ts = info[0]
        if last_pkt_ts is not None:
            pkt_dt = (ts - last_pkt_ts) / speed
            real_dt = time.time() - (last_real_ts or 0)
            if pkt_dt > real_dt:
                time.sleep(pkt_dt - real_dt)
        last_pkt_ts = ts
        last_real_ts = time.time()
        state.on_packet(*info)
        n += 1
    state.running = False
    print(f"[capture] replay finished after {n} usable packets")


# ---------- Flask app ----------

def make_app(state: State) -> Flask:
    app = Flask(__name__)

    @app.get("/")
    def index():
        return INDEX_HTML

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
