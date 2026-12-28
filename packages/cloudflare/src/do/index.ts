/**
 * Optional, opt-in fixed-shard SQLite Durable Object adapter for Better Auth 1.7+.
 *
 * NOT required for default edge-auth deployments (D1-only is $0 Free Tier / $5 Paid flat).
 * Use this subpath (`@edge-auth/cloudflare/do`) only when you explicitly require
 * strict cross-PoP global rate limiting or sub-60s atomic secondary storage.
 *
 * Enforces cloudflare/skills/durable-objects rules:
 * - SQLite storage (`new_sqlite_classes`)
 * - Fixed small shard pool via `getByName()` (never 1 global DO, never 1 DO per user)
 * - Parameterized SQL only
 * - `blockConcurrencyWhile()` strictly in constructor for schema initialization
 * - Single alarm scheduled to MIN(expires_at) with cleanup on empty
 */

export interface AtomicStoreRpc {
  getValue(key: string): Promise<string | null>;
  setValue(key: string, value: string, ttlSeconds?: number): Promise<void>;
  deleteValue(key: string): Promise<void>;
  consumeOnce(key: string): Promise<string | null>;
  incrementCounter(key: string, windowSeconds: number): Promise<{ count: number; resetAt: number }>;
}

export interface AtomicStoreNamespace {
  getByName(name: string): AtomicStoreRpc;
}

/** Deterministic FNV-1a 32-bit hash for fixed-shard routing. */
export function fnv1aShardIndex(key: string, shards: number): number {
  let hash = 0x811c9dc5;
  for (let i = 0; i < key.length; i++) {
    hash ^= key.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return (hash >>> 0) % shards;
}

export interface ShardedDoOptions {
  /** Number of shards in the fixed pool (default: 16). */
  shards?: number;
  /** Optional prefix for shard names (default: "edge-auth-shard"). */
  prefix?: string;
}

/**
 * Creates a Better Auth 1.7–compatible atomic `secondaryStorage` backed by a
 * fixed pool of SQLite Durable Objects.
 */
export function createShardedDoSecondaryStorage(
  namespace: AtomicStoreNamespace,
  options: ShardedDoOptions = {},
) {
  const shards = Math.max(1, Math.min(options.shards ?? 16, 256));
  const prefix = options.prefix ?? "edge-auth-shard";

  const getStub = (key: string): AtomicStoreRpc => {
    const idx = fnv1aShardIndex(key, shards);
    return namespace.getByName(`${prefix}-${idx}`);
  };

  return {
    async get(key: string): Promise<string | null> {
      return getStub(key).getValue(key);
    },
    async set(key: string, value: string, ttl?: number): Promise<void> {
      return getStub(key).setValue(key, value, ttl);
    },
    async delete(key: string): Promise<void> {
      return getStub(key).deleteValue(key);
    },
    async consume(key: string): Promise<string | null> {
      return getStub(key).consumeOnce(key);
    },
    async incrementRateLimit(
      key: string,
      windowSeconds: number,
    ): Promise<{ count: number; resetAt: number }> {
      return getStub(key).incrementCounter(key, windowSeconds);
    },
  };
}

/**
 * SQLite Durable Object storage kernel. Extend `DurableObject` in your Worker
 * and delegate RPC methods to an instance of `EdgeAuthSqliteKernel`.
 *
 * Keeping the SQLite kernel decoupled from `cloudflare:workers` allows this
 * package to remain portable across build environments while enforcing all
 * Durable Object SQLite invariants.
 */
export class EdgeAuthSqliteKernel {
  private readonly storage: DurableObjectStorage;

  constructor(storage: DurableObjectStorage) {
    this.storage = storage;
  }

  initSchema(): void {
    this.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS kv_entries (
        key TEXT PRIMARY KEY NOT NULL,
        value TEXT NOT NULL,
        expires_at INTEGER
      );
      CREATE INDEX IF NOT EXISTS idx_kv_expires_at ON kv_entries(expires_at);

      CREATE TABLE IF NOT EXISTS rate_counters (
        key TEXT PRIMARY KEY NOT NULL,
        count INTEGER NOT NULL,
        reset_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_rate_reset_at ON rate_counters(reset_at);
    `);
  }

  getValue(key: string, nowMs = Date.now()): string | null {
    const rows = this.storage.sql
      .exec<{ value: string; expires_at: number | null }>(
        "SELECT value, expires_at FROM kv_entries WHERE key = ?",
        key,
      )
      .toArray();
    const row = rows[0];
    if (!row) return null;
    if (row.expires_at !== null && row.expires_at <= nowMs) {
      this.storage.sql.exec("DELETE FROM kv_entries WHERE key = ?", key);
      return null;
    }
    return row.value;
  }

  async setValue(
    key: string,
    value: string,
    ttlSeconds?: number,
    nowMs = Date.now(),
  ): Promise<void> {
    const expiresAt =
      ttlSeconds !== undefined && ttlSeconds > 0 ? nowMs + Math.ceil(ttlSeconds * 1000) : null;
    this.storage.sql.exec(
      "INSERT OR REPLACE INTO kv_entries (key, value, expires_at) VALUES (?, ?, ?)",
      key,
      value,
      expiresAt,
    );
    await this.scheduleNextAlarm();
  }

  deleteValue(key: string): void {
    this.storage.sql.exec("DELETE FROM kv_entries WHERE key = ?", key);
  }

  consumeOnce(key: string, nowMs = Date.now()): string | null {
    const rows = this.storage.sql
      .exec<{ value: string; expires_at: number | null }>(
        "DELETE FROM kv_entries WHERE key = ? RETURNING value, expires_at",
        key,
      )
      .toArray();
    const row = rows[0];
    if (!row) return null;
    if (row.expires_at !== null && row.expires_at <= nowMs) {
      return null;
    }
    return row.value;
  }

  async incrementCounter(
    key: string,
    windowSeconds: number,
    nowMs = Date.now(),
  ): Promise<{ count: number; resetAt: number }> {
    const windowMs = Math.max(1, Math.floor(windowSeconds)) * 1000;
    const rows = this.storage.sql
      .exec<{ count: number; reset_at: number }>(
        "SELECT count, reset_at FROM rate_counters WHERE key = ?",
        key,
      )
      .toArray();
    const existing = rows[0];
    let count: number;
    let resetAt: number;

    if (!existing || existing.reset_at <= nowMs) {
      count = 1;
      resetAt = nowMs + windowMs;
      this.storage.sql.exec(
        "INSERT OR REPLACE INTO rate_counters (key, count, reset_at) VALUES (?, ?, ?)",
        key,
        count,
        resetAt,
      );
    } else {
      count = existing.count + 1;
      resetAt = existing.reset_at;
      this.storage.sql.exec("UPDATE rate_counters SET count = ? WHERE key = ?", count, key);
    }

    await this.scheduleNextAlarm();
    return { count, resetAt };
  }

  async pruneExpired(nowMs = Date.now()): Promise<void> {
    this.storage.sql.exec(
      "DELETE FROM kv_entries WHERE expires_at IS NOT NULL AND expires_at <= ?",
      nowMs,
    );
    this.storage.sql.exec("DELETE FROM rate_counters WHERE reset_at <= ?", nowMs);

    const remainingKv = this.storage.sql
      .exec<{ cnt: number }>("SELECT COUNT(*) as cnt FROM kv_entries")
      .one().cnt;
    const remainingRates = this.storage.sql
      .exec<{ cnt: number }>("SELECT COUNT(*) as cnt FROM rate_counters")
      .one().cnt;

    if (remainingKv === 0 && remainingRates === 0) {
      await this.storage.deleteAlarm();
      return;
    }

    await this.scheduleNextAlarm();
  }

  private async scheduleNextAlarm(): Promise<void> {
    const kvMin = this.storage.sql
      .exec<{ next_at: number | null }>(
        "SELECT MIN(expires_at) as next_at FROM kv_entries WHERE expires_at IS NOT NULL",
      )
      .one().next_at;
    const rateMin = this.storage.sql
      .exec<{ next_at: number | null }>("SELECT MIN(reset_at) as next_at FROM rate_counters")
      .one().next_at;

    const candidates = [kvMin, rateMin].filter((v): v is number => typeof v === "number");
    if (candidates.length === 0) return;

    const earliest = Math.min(...candidates);
    const currentAlarm = await this.storage.getAlarm();
    if (currentAlarm === null || earliest < currentAlarm) {
      await this.storage.setAlarm(earliest);
    }
  }
}
