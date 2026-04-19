export function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return (n / 1024).toFixed(1);
  return `${(n / 1024 / 1024).toFixed(1)}M`;
}
