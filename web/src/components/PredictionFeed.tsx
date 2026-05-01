import type { Prediction } from '../types';

interface Props {
  target: string | null;
  targetVendor?: string;
  predictions: Prediction[];
  counts: Record<string, number>;
  windowS: number;
  onClear: () => void;
}

const PRIV_VENDORS = new Set(['Random', 'Multicast', 'Unknown', '']);

function PeerCell({ p }: { p: Prediction }) {
  if (p.merged) {
    return (
      <span className="vendor priv" title="all peers merged">
        {p.peer}
      </span>
    );
  }
  const v = p.peer_vendor || 'Unknown';
  const dim = PRIV_VENDORS.has(v);
  return (
    <>
      <span className={`vendor${dim ? ' priv' : ''}`} title={v}>
        {v}
      </span>
      <span className="submac">{p.peer}</span>
    </>
  );
}

export function PredictionFeed({
  target, targetVendor, predictions, counts, windowS, onClear,
}: Props) {
  const reversed = [...predictions].reverse();
  return (
    <>
      <div className="target-header">
        <h2>
          Target: <span className="target">{target ?? '— none —'}</span>
          {target && targetVendor && (
            <span className="vendor target-vendor"> ({targetVendor})</span>
          )}
        </h2>
        {target && (
          <button className="clear" onClick={onClear}>
            Clear target
          </button>
        )}
      </div>

      <div className="summary">
        <div className="box vpn">
          <div className="n">{counts.VPN ?? 0}</div>
          <div className="lbl">VPN windows</div>
        </div>
        <div className="box nonvpn">
          <div className="n">{counts['Non-VPN'] ?? 0}</div>
          <div className="lbl">Non-VPN windows</div>
        </div>
        <div className="box">
          <div className="n">{predictions.length}</div>
          <div className="lbl">total flows</div>
        </div>
      </div>

      <h2>Recent windows</h2>
      <div className="preds">
        {!target && (
          <div className="empty">Select a MAC to begin classification.</div>
        )}
        {target && reversed.length === 0 && (
          <div className="empty waiting">
            <div className="spinner" aria-label="loading" />
            <div>Buffering packets for the new target…</div>
            <div className="hint">First prediction lands after a {windowS}s window closes.</div>
          </div>
        )}
        {reversed.map((p, i) => {
          const ws = new Date(p.window_start * 1000).toLocaleTimeString();
          const vpnP = p.proba?.VPN ?? 0;
          return (
            <div className="pred-row" key={`${p.window_start}-${p.peer}-${i}`}>
              <div>{ws}</div>
              <div><PeerCell p={p} /></div>
              <div className="num">{p.pkts}</div>
              <div className="bar">
                <span style={{ width: `${(vpnP * 100).toFixed(0)}%` }} />
              </div>
              <div className="label" data-l={p.label}>{p.label}</div>
            </div>
          );
        })}
      </div>
    </>
  );
}
