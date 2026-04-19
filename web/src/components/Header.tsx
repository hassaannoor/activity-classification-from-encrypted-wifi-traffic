interface Props {
  connected: boolean;
  running: boolean;
  source: string;
}

export function Header({ connected, running, source }: Props) {
  const status = !connected ? 'disconnected' : running ? 'capturing' : 'stopped';
  const dotClass = connected && running ? 'dot on' : 'dot off';
  return (
    <header>
      <h1>Live VPN/Non-VPN Classifier</h1>
      <div className="status">
        <span className={dotClass} />
        <span>{status}</span>
      </div>
      <div className="status muted">{source}</div>
    </header>
  );
}
