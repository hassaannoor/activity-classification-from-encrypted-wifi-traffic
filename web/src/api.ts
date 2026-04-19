import type { MacListResponse, PredictionsResponse } from './types';

export async function fetchMacs(): Promise<MacListResponse> {
  const r = await fetch('/api/macs');
  if (!r.ok) throw new Error(`/api/macs ${r.status}`);
  return r.json();
}

export async function fetchPredictions(): Promise<PredictionsResponse> {
  const r = await fetch('/api/predictions');
  if (!r.ok) throw new Error(`/api/predictions ${r.status}`);
  return r.json();
}

export async function setTarget(mac: string | null): Promise<{ target: string | null }> {
  const r = await fetch('/api/target', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ mac }),
  });
  if (!r.ok) throw new Error(`/api/target ${r.status}`);
  return r.json();
}
