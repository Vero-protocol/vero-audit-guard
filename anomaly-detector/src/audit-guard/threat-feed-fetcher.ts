import axios from "axios";

/** Default maximum age of threat-feed data before it is flagged stale (1 hour). */
export const DEFAULT_THREAT_FEED_MAX_AGE_MS = 60 * 60 * 1000;

export type ThreatFeedHealthStatus =
  | "unconfigured"
  | "never_loaded"
  | "stale"
  | "fresh";

export interface ThreatFeedHealth {
  status: ThreatFeedHealthStatus;
  /** True when at least one valid https feed URL is configured. */
  configured: boolean;
  /**
   * True when results cannot be trusted as current: the feed is
   * unconfigured, has never loaded successfully, or its last successful
   * update is older than `maxAgeMs`.
   */
  stale: boolean;
  lastUpdated: Date | null;
  /** Age of the cached data in ms, or null if it has never loaded. */
  ageMs: number | null;
  maxAgeMs: number;
  /** Configured URLs rejected for not being parseable https URLs. */
  invalidUrlCount: number;
  detail: string;
}

export interface ThreatCheckResult {
  address: string;
  isThreat: boolean;
  /** True when this result came from unconfigured/never-loaded/stale data. */
  stale: boolean;
  health: ThreatFeedHealth;
}

export interface ThreatFeedHealthAlert {
  type: "THREAT_FEED_UNCONFIGURED" | "THREAT_FEED_STALE";
  severity: "HIGH";
  detail: string;
  timestamp: number;
  health: ThreatFeedHealth;
}

export interface ThreatFeedFetcherOptions {
  /**
   * Feed URLs to use instead of THREAT_FEED_URLS / THREAT_FEED_URL.
   * Only parseable https URLs are accepted; anything else is rejected.
   */
  feedUrls?: string[];
  /** Max age before cached data is stale. Overrides THREAT_FEED_MAX_AGE_MS. */
  maxAgeMs?: number;
  /** Called whenever a health alert is raised (unconfigured or stale feed). */
  onHealthAlert?: (alert: ThreatFeedHealthAlert) => void;
  /** Clock override, primarily for tests. */
  now?: () => Date;
}

export class ThreatFeedFetcher {
  private threatAddresses: Set<string> = new Set<string>();
  private lastUpdated: Date | null = null;
  private readonly options: ThreatFeedFetcherOptions;

  constructor(options: ThreatFeedFetcherOptions = {}) {
    this.options = options;
  }

  /**
   * Fetches threat data from the configured URLs, parses them, and updates the in-memory cache.
   * If fetching fails, it keeps the last successfully cached data.
   *
   * When no valid https URL is configured, or the cached data is stale
   * (including never having loaded), a distinguishable health alert is
   * raised instead of silently reporting "no threats".
   */
  public async updateFeed(): Promise<void> {
    const { validUrls, invalidUrlCount } = this.resolveFeedUrls();
    if (invalidUrlCount > 0) {
      console.error(
        `[threat-feed-fetcher] Rejected ${invalidUrlCount} configured threat feed URL(s): ` +
          "only parseable https URLs are accepted."
      );
    }
    if (validUrls.length === 0) {
      this.raiseHealthAlertIfNeeded();
      return;
    }

    const newThreats = new Set<string>();
    let successfulFetches = 0;

    for (const url of validUrls) {
      try {
        // Log the origin only: feed URLs may carry credentials in the
        // path or query string.
        console.log(
          `[threat-feed-fetcher] Fetching threat feed from: ${new URL(url).origin}`
        );
        const response = await axios.get(url, { timeout: 4000 });
        const parsed = this.parseFeedData(response.data);

        parsed.forEach((addr) => newThreats.add(addr));
        successfulFetches++;
      } catch (err) {
        console.error(
          `[threat-feed-fetcher] Failed to fetch threat feed from ${new URL(url).origin}:`,
          (err as Error).message
        );
      }
    }

    if (successfulFetches > 0) {
      this.threatAddresses = newThreats;
      this.lastUpdated = this.now();
      console.log(`[threat-feed-fetcher] Feed updated. Loaded ${this.threatAddresses.size} unique threat indicator(s).`);
    } else {
      console.warn("[threat-feed-fetcher] All threat feed fetches failed. Retaining previously cached threat data.");
      this.raiseHealthAlertIfNeeded();
    }
  }

  /**
   * Check if a given address is present in the threat feed.
   * Use {@link checkThreat} when the caller needs to know whether the
   * result came from stale/unconfigured data.
   */
  public isThreat(address: string): boolean {
    return this.threatAddresses.has(address);
  }

  /**
   * Like {@link isThreat}, but flags the result when the underlying feed
   * data is unconfigured, never loaded, or older than the max age, so
   * "no threats" is never confused with "no feed".
   */
  public checkThreat(address: string, maxAgeMs?: number): ThreatCheckResult {
    const health = this.getHealth(maxAgeMs);
    return {
      address,
      isThreat: this.threatAddresses.has(address),
      stale: health.stale,
      health,
    };
  }

  /**
   * True when the feed is unconfigured, has never loaded successfully, or
   * its last successful update is older than `maxAgeMs` (default: the
   * configured max age, THREAT_FEED_MAX_AGE_MS or 1 hour).
   */
  public isStale(maxAgeMs?: number): boolean {
    return this.getHealth(maxAgeMs).stale;
  }

  /** Current feed health/staleness signal. */
  public getHealth(maxAgeMs?: number): ThreatFeedHealth {
    const resolvedMaxAgeMs = this.resolveMaxAgeMs(maxAgeMs);
    const { validUrls, invalidUrlCount } = this.resolveFeedUrls();
    const configured = validUrls.length > 0;
    const ageMs =
      this.lastUpdated === null
        ? null
        : Math.max(0, this.now().getTime() - this.lastUpdated.getTime());

    if (!configured) {
      return {
        status: "unconfigured",
        configured,
        stale: true,
        lastUpdated: this.lastUpdated,
        ageMs,
        maxAgeMs: resolvedMaxAgeMs,
        invalidUrlCount,
        detail:
          "Threat feed unconfigured: no valid https THREAT_FEED_URL(S) configured" +
          (invalidUrlCount > 0
            ? ` (${invalidUrlCount} configured URL(s) rejected as non-https or unparseable)`
            : "") +
          "; threat detection is inactive and 'no threats' cannot be distinguished from 'no feed'.",
      };
    }

    if (this.lastUpdated === null || ageMs === null) {
      return {
        status: "never_loaded",
        configured,
        stale: true,
        lastUpdated: null,
        ageMs: null,
        maxAgeMs: resolvedMaxAgeMs,
        invalidUrlCount,
        detail:
          "Threat feed has never loaded successfully; threat detection is " +
          "inactive and 'no threats' cannot be distinguished from 'no feed'.",
      };
    }

    const stale = ageMs > resolvedMaxAgeMs;
    return {
      status: stale ? "stale" : "fresh",
      configured,
      stale,
      lastUpdated: this.lastUpdated,
      ageMs,
      maxAgeMs: resolvedMaxAgeMs,
      invalidUrlCount,
      detail: stale
        ? `Threat feed data is stale: last updated ${this.lastUpdated.toISOString()} ` +
          `(${ageMs}ms ago, max age ${resolvedMaxAgeMs}ms); results may not reflect the active blocklist.`
        : `Threat feed data is fresh: last updated ${this.lastUpdated.toISOString()} (${ageMs}ms ago).`,
    };
  }

  /**
   * The health alert for the current state, or null when the feed is
   * configured and fresh.
   */
  public getHealthAlert(maxAgeMs?: number): ThreatFeedHealthAlert | null {
    const health = this.getHealth(maxAgeMs);
    if (!health.stale) {
      return null;
    }
    return {
      type:
        health.status === "unconfigured"
          ? "THREAT_FEED_UNCONFIGURED"
          : "THREAT_FEED_STALE",
      severity: "HIGH",
      detail: health.detail,
      timestamp: this.now().getTime(),
      health,
    };
  }

  /**
   * Raise the current health alert (console + onHealthAlert callback), if
   * any. Returns the alert, or null when the feed is configured and fresh.
   */
  public raiseHealthAlertIfNeeded(
    maxAgeMs?: number
  ): ThreatFeedHealthAlert | null {
    const alert = this.getHealthAlert(maxAgeMs);
    if (alert === null) {
      return null;
    }
    console.error(
      `[ALERT][${alert.severity}][${alert.type}] ${alert.detail}`
    );
    this.options.onHealthAlert?.(alert);
    return alert;
  }

  /**
   * Get the last successful update timestamp.
   */
  public getLastUpdated(): Date | null {
    return this.lastUpdated;
  }

  /**
   * Returns a copy of the current threat addresses.
   */
  public getThreatAddresses(): Set<string> {
    return new Set<string>(this.threatAddresses);
  }

  /**
   * Seed the cache directly. Protected on purpose: production code must
   * not be able to neuter or fabricate threat matching (the old public
   * setMockThreats/clearMockThreats/clearCache did exactly that). Tests
   * use a subclass, or inject feedUrls and mock the HTTP layer.
   */
  protected replaceThreatAddresses(
    addresses: Iterable<string>,
    updatedAt: Date | null = this.now()
  ): void {
    this.threatAddresses = new Set<string>(addresses);
    this.lastUpdated = updatedAt;
  }

  /** Clear the cache. Protected for the same reason as above. */
  protected clearThreatCache(): void {
    this.threatAddresses.clear();
    this.lastUpdated = null;
  }

  private now(): Date {
    return this.options.now ? this.options.now() : new Date();
  }

  private resolveMaxAgeMs(maxAgeMs?: number): number {
    // An explicit argument/option of 0 is honoured (any age is stale);
    // the env var must be positive to take effect.
    for (const candidate of [maxAgeMs, this.options.maxAgeMs]) {
      if (
        candidate !== undefined &&
        Number.isFinite(candidate) &&
        candidate >= 0
      ) {
        return candidate;
      }
    }
    const fromEnv = Number(process.env.THREAT_FEED_MAX_AGE_MS);
    if (Number.isFinite(fromEnv) && fromEnv > 0) {
      return fromEnv;
    }
    return DEFAULT_THREAT_FEED_MAX_AGE_MS;
  }

  private resolveFeedUrls(): { validUrls: string[]; invalidUrlCount: number } {
    const rawUrls =
      this.options.feedUrls ??
      (process.env.THREAT_FEED_URLS ?? process.env.THREAT_FEED_URL ?? "")
        .split(",")
        .map((url) => url.trim())
        .filter(Boolean);

    const validUrls: string[] = [];
    let invalidUrlCount = 0;
    for (const rawUrl of rawUrls) {
      const url = rawUrl.trim();
      if (!url) continue;
      try {
        if (new URL(url).protocol !== "https:") {
          invalidUrlCount++;
          continue;
        }
        validUrls.push(url);
      } catch {
        invalidUrlCount++;
      }
    }
    return { validUrls, invalidUrlCount };
  }

  private parseFeedData(data: unknown): Set<string> {
    const addresses = new Set<string>();
    const stellarAddressRegex = /^G[A-Z2-7]{55}$/;

    if (!data) return addresses;

    // Helper to recursively find stellar addresses in nested JSON
    const extractFromJson = (obj: any) => {
      if (typeof obj === "string") {
        if (stellarAddressRegex.test(obj)) {
          addresses.add(obj);
        }
      } else if (Array.isArray(obj)) {
        for (const item of obj) {
          extractFromJson(item);
        }
      } else if (typeof obj === "object" && obj !== null) {
        for (const key of Object.keys(obj)) {
          extractFromJson(obj[key]);
        }
      }
    };

    if (typeof data === "object") {
      extractFromJson(data);
    } else if (typeof data === "string") {
      try {
        const parsedJson = JSON.parse(data);
        extractFromJson(parsedJson);
      } catch {
        const tokens = data.split(/[\s,;\n\r]+/);
        for (const token of tokens) {
          const trimmed = token.trim();
          if (stellarAddressRegex.test(trimmed)) {
            addresses.add(trimmed);
          }
        }
      }
    }

    return addresses;
  }
}
