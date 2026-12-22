/**
 * Integration tests for PolicyEngine's opt-in policy-bundle signature check
 * (Issue #171 / VAG-003, Issue #311). Verifies that confirmed tampering is a
 * hard violation that blocks the build (NON_COMPLIANT), non-critical
 * verification failures remain warnings, and the check is a no-op when
 * signing is not configured.
 */

import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { Keypair } from "@stellar/stellar-sdk";
import PolicyEngine, { PRData } from "./policy-engine";
import {
  computeBundleManifest,
  signBundleManifest,
} from "./policy-bundle-verifier";

describe("PolicyEngine — policy bundle verification integration", () => {
  let tmpDir: string;
  let policiesDir: string;
  const relayer = Keypair.random();
  const signer = Keypair.random();

  const signPRData = (prData: PRData, timestamp: number): PRData => {
    const payload = JSON.stringify({
      pull_request: prData.pull_request,
      files_modified: prData.files_modified,
      additions: prData.additions,
      deletions: prData.deletions,
      dependencies_added: prData.dependencies_added,
      dependencies_updated: prData.dependencies_updated,
      relayer: relayer.publicKey(),
      timestamp,
    });
    return {
      ...prData,
      relayer: relayer.publicKey(),
      signature: relayer.sign(Buffer.from(payload)).toString("hex"),
      timestamp,
    };
  };

  const basePR = (): PRData =>
    signPRData(
      {
        pull_request: {
          title: "Valid compliant PR title that is long enough",
          body: "Detailed description with test and changelog mentioned.",
          labels: ["security", "trivial"],
          base_branch: "develop",
          head_branch: "feature/test",
          number: 1,
          author: "test-user",
        },
        files_modified: ["src/test.ts"],
        additions: 10,
        deletions: 5,
      },
      Date.now()
    );

  const writeSignedManifestAndSignature = (): void => {
    const manifest = computeBundleManifest(policiesDir);
    fs.writeFileSync(
      path.join(policiesDir, "bundle.manifest.json"),
      JSON.stringify(manifest, null, 2)
    );
    process.env.POLICY_BUNDLE_SIGNATURE = signBundleManifest(manifest, signer);
    process.env.POLICY_BUNDLE_SIGNERS = signer.publicKey();
  };

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "vag-pe-bundle-"));
    policiesDir = path.join(tmpDir, "policies");
    fs.mkdirSync(policiesDir);
    fs.writeFileSync(
      path.join(policiesDir, "pr_compliance.rego"),
      "package pr.compliance\ndeny := false\n"
    );
    process.env.AUTHORIZED_ADDRESSES = relayer.publicKey();
  });

  afterEach(() => {
    delete process.env.AUTHORIZED_ADDRESSES;
    delete process.env.POLICY_BUNDLE_SIGNATURE;
    delete process.env.POLICY_BUNDLE_SIGNERS;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it("is a no-op when bundle signing is not configured", async () => {
    const engine = new PolicyEngine(policiesDir);
    const result = await engine.evaluate(basePR());
    expect(
      result.warnings.some((w) => w.rule.startsWith("POLICY_BUNDLE_"))
    ).toBe(false);
  });

  it("adds no bundle warning when the signed bundle is intact", async () => {
    writeSignedManifestAndSignature();
    const engine = new PolicyEngine(policiesDir);
    const result = await engine.evaluate(basePR());
    expect(
      result.warnings.some((w) => w.rule.startsWith("POLICY_BUNDLE_"))
    ).toBe(false);
  });

  it("blocks the build (NON_COMPLIANT) when the bundle is tampered", async () => {
    writeSignedManifestAndSignature();
    // Tamper AFTER signing — as a compromised runner would.
    fs.writeFileSync(
      path.join(policiesDir, "pr_compliance.rego"),
      "package pr.compliance\ndeny := true # backdoor\n"
    );

    const engine = new PolicyEngine(policiesDir);
    const result = await engine.evaluate(basePR());

    // Confirmed tampering is a hard violation, not a warning (Issue #311).
    expect(result.status).toBe("NON_COMPLIANT");
    const bundleViolation = result.violations.find(
      (v) => v.rule === "POLICY_BUNDLE_TAMPERED"
    );
    expect(bundleViolation).toBeDefined();
    expect(bundleViolation?.severity).toBe("CRITICAL");
    expect(
      result.warnings.some((w) => w.rule === "POLICY_BUNDLE_TAMPERED")
    ).toBe(false);
    expect(result.violations_count).toBe(result.violations.length);
    expect(result.violations_count).toBeGreaterThan(0);
    expect(
      result.high_severity_violations.some(
        (v) => v.rule === "POLICY_BUNDLE_TAMPERED"
      )
    ).toBe(true);
    expect(result.summary).toContain("tampering detected");
  });

  it("blocks the build when the bundle signature does not verify against a trusted signer", async () => {
    writeSignedManifestAndSignature();
    // The manifest was signed by `signer`, but only a different key is trusted.
    process.env.POLICY_BUNDLE_SIGNERS = Keypair.random().publicKey();

    const engine = new PolicyEngine(policiesDir);
    const result = await engine.evaluate(basePR());

    expect(result.status).toBe("NON_COMPLIANT");
    expect(
      result.violations.some(
        (v) =>
          v.rule === "POLICY_BUNDLE_SIGNATURE_INVALID" &&
          v.severity === "CRITICAL"
      )
    ).toBe(true);
    expect(result.violations_count).toBe(result.violations.length);
  });

  it("keeps non-critical verification failures as warnings, not violations", async () => {
    // Signing is configured, but no signed manifest exists on disk.
    process.env.POLICY_BUNDLE_SIGNATURE = "00".repeat(64);
    process.env.POLICY_BUNDLE_SIGNERS = signer.publicKey();

    const engine = new PolicyEngine(policiesDir);
    const result = await engine.evaluate(basePR());

    const bundleWarning = result.warnings.find(
      (w) => w.rule === "POLICY_BUNDLE_MANIFEST_MISSING"
    );
    expect(bundleWarning).toBeDefined();
    expect(bundleWarning?.severity).toBe("HIGH");
    expect(
      result.violations.some((v) => v.rule.startsWith("POLICY_BUNDLE_"))
    ).toBe(false);
    expect(result.status).not.toBe("NON_COMPLIANT");
    expect(result.warnings_count).toBe(result.warnings.length);
  });
});
