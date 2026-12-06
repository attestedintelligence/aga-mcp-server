export function utcNow(): string { return new Date().toISOString(); }

export function isWithinPeriod(now: string, effective: string, expiration?: string | null): boolean {
  // An unparseable bound is outside the period: every comparison with NaN is false, which
  // would otherwise read as inside it (fail open).
  const n = Date.parse(now);
  const e = Date.parse(effective);
  if (!Number.isFinite(n) || !Number.isFinite(e) || n < e) return false;
  if (expiration) {
    const x = Date.parse(expiration);
    if (!Number.isFinite(x) || n > x) return false;
  }
  return true;
}

export function isExpired(issuedAt: string, ttlSeconds: number): boolean {
  // Half-open validity window [issued, issued + ttl): the artifact is expired the instant the TTL
  // elapses, so a zero-TTL artifact is born expired. ">=" (not ">") makes this deterministic at the
  // boundary — otherwise a zero-TTL check landing in the same millisecond as issuance reads as live.
  // A NaN TTL or an unparseable issue time is expired, never live (a comparison with NaN is false).
  const end = Date.parse(issuedAt) + ttlSeconds * 1000;
  return !Number.isFinite(end) || Date.now() >= end;
}
