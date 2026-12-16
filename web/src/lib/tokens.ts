const DAY_MS = 24 * 60 * 60 * 1000;

// Whole days of 24 hours, rounded down. Less than one day left, including the
// exact expiry instant, is "expires today". A time already past, or a value
// that is not a date, is "expired" so the UI never treats it as still valid.
export function expiryLabel(expiresAt: string, now: number): string {
  const then = Date.parse(expiresAt);
  if (!Number.isFinite(then) || !Number.isFinite(now)) return "expired";
  const remaining = then - now;
  if (remaining < 0) return "expired";
  const days = Math.floor(remaining / DAY_MS);
  if (days <= 0) return "expires today";
  if (days === 1) return "expires in 1 day";
  return `expires in ${days} days`;
}

// scopeLabel is one sentence for each API token scope (ADR 0004).
export function scopeLabel(scope: string): string {
  switch (scope) {
    case "read":
      return "Read everything, change nothing.";
    case "restart":
      return "Read, and restart containers.";
    case "update":
      return "Read, and apply image updates.";
    case "admin":
      return "Every administrator route except managing tokens, signing out and changing a password.";
    default:
      return "This scope is not recognised.";
  }
}
