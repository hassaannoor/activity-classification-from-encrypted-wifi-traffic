import type { MacRow } from '../types';
import { fmtBytes } from '../format';

interface Props {
  macs: MacRow[];
  selected: string | null;
  onSelect: (mac: string) => void;
  onHoverChange: (hovering: boolean) => void;
}

const PRIVATE = new Set(['Random', 'Multicast', 'Unknown', '']);

export function MacList({ macs, selected, onSelect, onHoverChange }: Props) {
  return (
    <table
      className="mac-table"
      onMouseEnter={() => onHoverChange(true)}
      onMouseLeave={() => onHoverChange(false)}
    >
      <thead>
        <tr>
          <th>Vendor / MAC</th>
          <th className="num">Packets</th>
          <th className="num">KB</th>
          <th className="num">last</th>
        </tr>
      </thead>
      <tbody>
        {macs.map((m) => {
          const priv = PRIVATE.has(m.vendor);
          const sel = m.mac === selected;
          // React's keyed reconciliation by m.mac keeps the same <tr> node
          // when MACs reorder, so clicks always hit the right row.
          return (
            <tr
              key={m.mac}
              className={`mac-row${sel ? ' selected' : ''}`}
              onClick={() => onSelect(m.mac)}
            >
              <td>
                <span
                  className={`vendor${priv ? ' priv' : ''}`}
                  title={m.vendor || 'Unknown'}
                >
                  {m.vendor || 'Unknown'}
                </span>
                <span className="submac">{m.mac}</span>
              </td>
              <td className="num">{m.pkts.toLocaleString()}</td>
              <td className="num">{fmtBytes(m.bytes)}</td>
              <td className="num">{m.last_seen_ago.toFixed(1)}s</td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}
