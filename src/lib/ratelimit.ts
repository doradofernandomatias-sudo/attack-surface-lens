export class RateLimiter {
  private attempts = new Map<string, number[]>();

  constructor(private limit: number, private windowMs: number, private maxClients = 4096) {}

  check(key: string, now = Date.now()): number {
    const recent = (this.attempts.get(key) ?? []).filter((time) => time > now - this.windowMs);
    if (recent.length >= this.limit) return Math.ceil((recent[0] + this.windowMs - now) / 1000);

    if (!this.attempts.has(key) && this.attempts.size >= this.maxClients) {
      for (const [id, timestamps] of this.attempts) {
        if (timestamps[timestamps.length - 1] <= now - this.windowMs) this.attempts.delete(id);
      }
      if (this.attempts.size >= this.maxClients) return Math.ceil(this.windowMs / 1000);
    }

    this.attempts.set(key, [...recent, now]);
    return 0;
  }
}
