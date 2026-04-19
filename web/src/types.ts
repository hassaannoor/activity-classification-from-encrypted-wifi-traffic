export interface MacRow {
  mac: string;
  vendor: string;
  pkts: number;
  bytes: number;
  last_seen_ago: number;
}

export interface Prediction {
  window_start: number;
  window_end: number;
  peer: string;
  peer_vendor: string;
  merged: boolean;
  pkts: number;
  label: string;
  proba: Record<string, number>;
}

export interface MacListResponse {
  macs: MacRow[];
  target: string | null;
  running: boolean;
  source: string;
  window_s: number;
}

export interface PredictionsResponse {
  predictions: Prediction[];
  counts: Record<string, number>;
}
