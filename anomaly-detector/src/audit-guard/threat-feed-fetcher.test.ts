import axios from "axios";
import {
  ThreatFeedFetcher,
  ThreatFeedFetcherOptions,
} from "./threat-feed-fetcher";

jest.mock("axios");
const mockedAxios = axios as jest.Mocked<typeof axios>;

const ADDR_A = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const ADDR_B = "GBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
const ADDR_C = "GCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC";

/**
 * Test-only subclass: seeding the cache is protected on the production
 * class so production code cannot neuter threat matching (#353).
 */
class TestThreatFeedFetcher extends ThreatFeedFetcher {
  public seedThreats(addresses: string[], updatedAt: Date | null): void {
    this.replaceThreatAddresses(addresses, updatedAt);
  }

  public clearForTest(): void {
    this.clearThreatCache();
  }
}

describe("ThreatFeedFetcher", () => {
  let fetcher: ThreatFeedFetcher;
  const originalEnv = process.env;

  beforeEach(() => {
    jest.resetModules();
    process.env = { ...originalEnv };
    delete process.env.THREAT_FEED_URL;
    delete process.env.THREAT_FEED_URLS;
    delete process.env.THREAT_FEED_MAX_AGE_MS;
    fetcher = new ThreatFeedFetcher();
    mockedAxios.get.mockReset();
  });

  afterAll(() => {
    process.env = originalEnv;
  });

  it("raises a distinguishable unconfigured alert instead of silence when no feed URL is set", async () => {
    process.env.THREAT_FEED_URL = "";
    process.env.THREAT_FEED_URLS = "";

    const errorSpy = jest.spyOn(console, "error").mockImplementation();
    await fetcher.updateFeed();

    expect(errorSpy).toHaveBeenCalledWith(
      expect.stringContaining("[ALERT][HIGH][THREAT_FEED_UNCONFIGURED]")
    );
    expect(errorSpy).toHaveBeenCalledWith(
      expect.stringContaining("Threat feed unconfigured")
    );
    expect(mockedAxios.get).not.toHaveBeenCalled();
    expect(fetcher.getLastUpdated()).toBeNull();
    expect(fetcher.getThreatAddresses().size).toBe(0);

    const health = fetcher.getHealth();
    expect(health.status).toBe("unconfigured");
    expect(health.configured).toBe(false);
    expect(health.stale).toBe(true);
    expect(fetcher.isStale()).toBe(true);
    // A "no threat" result is flagged stale, not presented as clean.
    expect(fetcher.checkThreat(ADDR_A)).toMatchObject({
      isThreat: false,
      stale: true,
    });
    expect(fetcher.getHealthAlert()?.type).toBe("THREAT_FEED_UNCONFIGURED");
    errorSpy.mockRestore();
  });

  it("invokes onHealthAlert for an unconfigured feed", async () => {
    const onHealthAlert = jest.fn();
    const unconfigured = new ThreatFeedFetcher({
      feedUrls: [],
      onHealthAlert,
    });
    const errorSpy = jest.spyOn(console, "error").mockImplementation();

    await unconfigured.updateFeed();

    expect(onHealthAlert).toHaveBeenCalledTimes(1);
    expect(onHealthAlert).toHaveBeenCalledWith(
      expect.objectContaining({ type: "THREAT_FEED_UNCONFIGURED" })
    );
    errorSpy.mockRestore();
  });

  it("rejects non-https and unparseable feed URLs without fetching them", async () => {
    process.env.THREAT_FEED_URLS =
      "http://example.com/feed.txt,not a url,ftp://example.com/feed.txt";

    const errorSpy = jest.spyOn(console, "error").mockImplementation();
    await fetcher.updateFeed();

    expect(mockedAxios.get).not.toHaveBeenCalled();
    expect(errorSpy).toHaveBeenCalledWith(
      expect.stringContaining("Rejected 3 configured threat feed URL(s)")
    );
    const health = fetcher.getHealth();
    expect(health.status).toBe("unconfigured");
    expect(health.invalidUrlCount).toBe(3);
    expect(health.detail).toContain("rejected as non-https or unparseable");
    errorSpy.mockRestore();
  });

  it("fetches only the valid https URLs when some configured URLs are invalid", async () => {
    process.env.THREAT_FEED_URLS =
      "http://example.com/feed.txt,https://example.com/feed.txt";
    mockedAxios.get.mockResolvedValueOnce({ data: ADDR_A });
    const errorSpy = jest.spyOn(console, "error").mockImplementation();
    const logSpy = jest.spyOn(console, "log").mockImplementation();

    await fetcher.updateFeed();

    expect(mockedAxios.get).toHaveBeenCalledTimes(1);
    expect(mockedAxios.get).toHaveBeenCalledWith(
      "https://example.com/feed.txt",
      { timeout: 4000 }
    );
    expect(fetcher.isThreat(ADDR_A)).toBe(true);
    expect(fetcher.getHealth().status).toBe("fresh");
    errorSpy.mockRestore();
    logSpy.mockRestore();
  });

  it("parses line-delimited plain text feed", async () => {
    process.env.THREAT_FEED_URL = "https://example.com/feed.txt";
    const rawData = `
      ${ADDR_A}
      # comment line
      ${ADDR_B}
      not-an-address
    `;
    mockedAxios.get.mockResolvedValueOnce({ data: rawData });
    const logSpy = jest.spyOn(console, "log").mockImplementation();

    await fetcher.updateFeed();
    const threats = fetcher.getThreatAddresses();
    expect(threats.size).toBe(2);
    expect(threats.has(ADDR_A)).toBe(true);
    expect(threats.has(ADDR_B)).toBe(true);
    expect(fetcher.isThreat(ADDR_A)).toBe(true);
    expect(fetcher.isThreat(ADDR_C)).toBe(false);
    expect(fetcher.getLastUpdated()).toBeInstanceOf(Date);
    expect(fetcher.isStale()).toBe(false);
    expect(fetcher.checkThreat(ADDR_A)).toMatchObject({
      isThreat: true,
      stale: false,
    });
    expect(fetcher.getHealthAlert()).toBeNull();
    logSpy.mockRestore();
  });

  it("parses JSON array feed", async () => {
    process.env.THREAT_FEED_URL = "https://example.com/feed.json";
    const rawData = [ADDR_A, ADDR_B];
    mockedAxios.get.mockResolvedValueOnce({ data: rawData });
    const logSpy = jest.spyOn(console, "log").mockImplementation();

    await fetcher.updateFeed();
    const threats = fetcher.getThreatAddresses();
    expect(threats.size).toBe(2);
    expect(threats.has(ADDR_A)).toBe(true);
    logSpy.mockRestore();
  });

  it("parses complex nested JSON feed", async () => {
    process.env.THREAT_FEED_URLS = "https://example.com/feed1.json";
    const rawData = {
      status: "success",
      indicators: [
        {
          id: "1",
          value: ADDR_A,
          type: "crypto",
        },
        {
          id: "2",
          value: ADDR_B,
          type: "crypto",
        },
      ],
      metadata: {
        other_stuff: "value",
      },
    };
    mockedAxios.get.mockResolvedValueOnce({ data: rawData });
    const logSpy = jest.spyOn(console, "log").mockImplementation();

    await fetcher.updateFeed();
    const threats = fetcher.getThreatAddresses();
    expect(threats.size).toBe(2);
    expect(threats.has(ADDR_A)).toBe(true);
    logSpy.mockRestore();
  });

  it("falls back to cached threats if fetch fails, and flags them stale past the max age", async () => {
    process.env.THREAT_FEED_URL = "https://example.com/feed.txt";
    const logSpy = jest.spyOn(console, "log").mockImplementation();

    // First fetch succeeds
    mockedAxios.get.mockResolvedValueOnce({ data: ADDR_A });
    await fetcher.updateFeed();
    expect(fetcher.getThreatAddresses().size).toBe(1);
    const firstUpdate = fetcher.getLastUpdated();
    expect(firstUpdate).not.toBeNull();
    expect(fetcher.isStale()).toBe(false);

    // Second fetch fails while the cache is still fresh: data is retained
    // and no stale alert is raised yet.
    mockedAxios.get.mockRejectedValueOnce(new Error("Network error"));
    const errorSpy = jest.spyOn(console, "error").mockImplementation();
    const warnSpy = jest.spyOn(console, "warn").mockImplementation();

    await fetcher.updateFeed();

    expect(fetcher.getThreatAddresses().size).toBe(1);
    expect(fetcher.isThreat(ADDR_A)).toBe(true);
    expect(fetcher.getLastUpdated()).toEqual(firstUpdate);
    expect(errorSpy).not.toHaveBeenCalledWith(
      expect.stringContaining("THREAT_FEED_STALE")
    );

    // Once the retained data is older than the max age it is flagged stale
    // (exercised with an explicitly aged seed in the timed test below).
    const aged = new TestThreatFeedFetcher({
      feedUrls: ["https://example.com/feed.txt"],
      maxAgeMs: 60_000,
    });
    aged.seedThreats([ADDR_A], new Date(Date.now() - 120_000));
    expect(aged.isStale()).toBe(true);
    expect(aged.checkThreat(ADDR_A)).toMatchObject({
      isThreat: true,
      stale: true,
    });
    expect(aged.getHealth().status).toBe("stale");
    expect(aged.getHealthAlert()?.type).toBe("THREAT_FEED_STALE");

    errorSpy.mockRestore();
    warnSpy.mockRestore();
    logSpy.mockRestore();
  });

  it("raises a stale alert when fetches keep failing past the max age", async () => {
    const start = new Date("2026-12-21T00:00:00.000Z");
    let now = start;
    const options: ThreatFeedFetcherOptions = {
      feedUrls: ["https://example.com/feed.txt"],
      maxAgeMs: 60_000,
      now: () => now,
    };
    const timed = new ThreatFeedFetcher(options);
    const logSpy = jest.spyOn(console, "log").mockImplementation();
    const errorSpy = jest.spyOn(console, "error").mockImplementation();
    const warnSpy = jest.spyOn(console, "warn").mockImplementation();

    mockedAxios.get.mockResolvedValueOnce({ data: ADDR_A });
    await timed.updateFeed();
    expect(timed.getHealth().status).toBe("fresh");

    // Two minutes later every fetch fails: cache is retained but stale,
    // and the update raises the stale alert.
    now = new Date(start.getTime() + 120_000);
    mockedAxios.get.mockRejectedValueOnce(new Error("Network error"));
    await timed.updateFeed();

    expect(timed.isThreat(ADDR_A)).toBe(true);
    expect(timed.isStale()).toBe(true);
    expect(timed.getHealth()).toMatchObject({
      status: "stale",
      ageMs: 120_000,
      maxAgeMs: 60_000,
    });
    expect(errorSpy).toHaveBeenCalledWith(
      expect.stringContaining("[ALERT][HIGH][THREAT_FEED_STALE]")
    );

    logSpy.mockRestore();
    errorSpy.mockRestore();
    warnSpy.mockRestore();
  });

  it("reports never_loaded (stale) when configured but no fetch has ever succeeded", async () => {
    process.env.THREAT_FEED_URL = "https://example.com/feed.txt";
    mockedAxios.get.mockRejectedValueOnce(new Error("Network error"));
    const errorSpy = jest.spyOn(console, "error").mockImplementation();
    const warnSpy = jest.spyOn(console, "warn").mockImplementation();
    const logSpy = jest.spyOn(console, "log").mockImplementation();

    await fetcher.updateFeed();

    const health = fetcher.getHealth();
    expect(health.status).toBe("never_loaded");
    expect(health.configured).toBe(true);
    expect(health.stale).toBe(true);
    expect(health.ageMs).toBeNull();
    expect(fetcher.checkThreat(ADDR_A)).toMatchObject({
      isThreat: false,
      stale: true,
    });
    expect(errorSpy).toHaveBeenCalledWith(
      expect.stringContaining("[ALERT][HIGH][THREAT_FEED_STALE]")
    );
    expect(errorSpy).toHaveBeenCalledWith(
      expect.stringContaining("never loaded successfully")
    );

    errorSpy.mockRestore();
    warnSpy.mockRestore();
    logSpy.mockRestore();
  });

  it("honours THREAT_FEED_MAX_AGE_MS for the staleness bound", () => {
    process.env.THREAT_FEED_URL = "https://example.com/feed.txt";
    process.env.THREAT_FEED_MAX_AGE_MS = "1000";
    const seeded = new TestThreatFeedFetcher();
    seeded.seedThreats([ADDR_A], new Date(Date.now() - 5_000));

    expect(seeded.getHealth().maxAgeMs).toBe(1000);
    expect(seeded.isStale()).toBe(true);
    // An explicit argument overrides the configured bound.
    expect(seeded.isStale(60_000)).toBe(false);
  });

  it("does not expose mock/clear methods that production code could use to neuter matching", () => {
    const production = fetcher as unknown as Record<string, unknown>;
    expect(production.setMockThreats).toBeUndefined();
    expect(production.clearMockThreats).toBeUndefined();
    expect(production.clearCache).toBeUndefined();
  });

  it("supports seeding threats via a test-only subclass", () => {
    const seeded = new TestThreatFeedFetcher({
      feedUrls: ["https://example.com/feed.txt"],
    });
    expect(seeded.isThreat(ADDR_A)).toBe(false);
    seeded.seedThreats([ADDR_A], new Date());
    expect(seeded.isThreat(ADDR_A)).toBe(true);
    expect(seeded.checkThreat(ADDR_A)).toMatchObject({
      isThreat: true,
      stale: false,
    });
    seeded.clearForTest();
    expect(seeded.isThreat(ADDR_A)).toBe(false);
    expect(seeded.getHealth().status).toBe("never_loaded");
  });
});
