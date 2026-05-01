import { useCallback, useEffect, useRef, useState } from 'react';
import { Header } from './components/Header';
import { MacList } from './components/MacList';
import { PredictionFeed } from './components/PredictionFeed';
import { fetchMacs, fetchPredictions, setTarget } from './api';
import type { MacRow, Prediction } from './types';

export default function App() {
  const [macs, setMacs] = useState<MacRow[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [running, setRunning] = useState(false);
  const [source, setSource] = useState('');
  const [predictions, setPredictions] = useState<Prediction[]>([]);
  const [counts, setCounts] = useState<Record<string, number>>({});
  const [connected, setConnected] = useState(true);
  const [windowS, setWindowS] = useState<number>(15);

  // Pause MAC-list refresh while the cursor is hovering the table so rows
  // can't reorder out from under a click. A ref (not state) avoids
  // re-rendering on every mouseenter/leave.
  const hoveringRef = useRef(false);

  const pollMacs = useCallback(async () => {
    if (hoveringRef.current) return;
    try {
      const j = await fetchMacs();
      setMacs(j.macs);
      setSelected(j.target);
      setRunning(j.running);
      setSource(j.source);
      setWindowS(j.window_s);
      setConnected(true);
    } catch {
      setConnected(false);
    }
  }, []);

  const pollPreds = useCallback(async () => {
    try {
      const j = await fetchPredictions();
      setPredictions(j.predictions);
      setCounts(j.counts);
    } catch {
      // pollMacs surfaces the disconnected state
    }
  }, []);

  useEffect(() => {
    pollMacs();
    pollPreds();
    const m = setInterval(pollMacs, 1500);
    const p = setInterval(pollPreds, 1000);
    return () => {
      clearInterval(m);
      clearInterval(p);
    };
  }, [pollMacs, pollPreds]);

  const handleSelect = useCallback(
    async (mac: string | null) => {
      // Optimistic UI: highlight + clear stale predictions/summary immediately.
      // Without this, the previous target's predictions linger until the next
      // /api/predictions poll lands (~1 s), looking like the new target is
      // already classified.
      setSelected(mac);
      setPredictions([]);
      setCounts({});
      try {
        await setTarget(mac);
        pollPreds();
      } catch (e) {
        console.error('setTarget failed', e);
      }
    },
    [pollPreds],
  );

  const selectedRow = macs.find((m) => m.mac === selected);

  return (
    <div className="app">
      <Header connected={connected} running={running} source={source} />
      <main>
        <section className="left">
          <h2>Devices (busiest first)</h2>
          <MacList
            macs={macs}
            selected={selected}
            onSelect={handleSelect}
            onHoverChange={(h) => {
              hoveringRef.current = h;
            }}
          />
        </section>
        <section className="right">
          <PredictionFeed
            target={selected}
            targetVendor={selectedRow?.vendor}
            predictions={predictions}
            counts={counts}
            windowS={windowS}
            onClear={() => handleSelect(null)}
          />
        </section>
      </main>
    </div>
  );
}
