import { hex } from "./bytes.js";
import { launchInputsAreZero, reportDataMatches, verifyCollateral, verifySignatures } from "./dcap.js";
import {
  checkDocument,
  isValidRepo,
  SIGSTORE_CODE_V1,
  SIGSTORE_HARDWARE_V1,
  TDX_QUOTE_V1,
  type CollateralEntry,
} from "./document.js";
import { fail, VerificationError, type Registers } from "./error.js";
import { appraiseTdx, MINIMUM_EVAL } from "./policy.js";
import { checkPolicy, matchPolicy, type PolicyMatch, type RouterPolicy } from "./router-policy.js";
import { verifyCode, verifyHardware, type SigstoreRoots } from "./sigstore.js";

const HARDWARE_REPO = "tinfoilsh/hardware-measurements";
const PROFILES = ["small_0d_v011"];

/** The stages of a verification, in order. A failure belongs to the last stage yielded. */
export const VERIFICATION_STEPS = ["document", "signatures", "collateral", "tdFields", "measurements"] as const;
export type VerificationStep = (typeof VERIFICATION_STEPS)[number];

export interface RouterEvidence {
  tlsPublicKey: string;
  hpkePublicKey: string;
  mrtd: string;
  rtmrs: [string, string, string, string];
  hardware: string;
  releaseDigest: string;
  releaseTag: string;
  codeMeasurement: { type: string; registers: string[] };
  tcbStatus: "UpToDate";
  /** Unix seconds: the earlier `nextUpdate` of the TCB info and the QE identity. */
  collateralExpiresAt: number;
  /** Lowercase hex FMSPC of the platform. */
  fmspc: string;
  /** TCB evaluation data numbers of the signed TCB info and QE identity. */
  editions: { tcbInfo: number; qeIdentity: number };
}

export interface PinnedRouterEvidence extends RouterEvidence {
  matched: PolicyMatch;
}

export interface VerifyOptions {
  rootDer?: Uint8Array;
  sigstore?: SigstoreRoots;
}

export function verifyRouterDocument(
  bytes: Uint8Array,
  nonce: Uint8Array,
  repo: string,
  nowSecs: number,
  options: VerifyOptions = {},
): RouterEvidence {
  const steps = stages(bytes, nonce, repo, 0, () => undefined, nowSecs, options);
  for (;;) {
    const next = steps.next();
    if (next.done === true) return next.value.evidence;
  }
}

/**
 * Verifies like `verifyRouterDocument` with `policy` applied, yielding each step before it runs.
 * Drive it with `next()`: an error thrown by `next()` belongs to the step yielded last.
 */
export function* verifyRouterSteps(
  bytes: Uint8Array,
  nonce: Uint8Array,
  policy: RouterPolicy,
  nowSecs: number,
  options: VerifyOptions = {},
): Generator<VerificationStep, PinnedRouterEvidence, void> {
  checkPolicy(policy);
  const { evidence, matched } = yield* stages(
    bytes,
    nonce,
    policy.repo,
    policy.editionFloor,
    (measured) => matchPolicy(policy, measured),
    nowSecs,
    options,
  );
  return { ...evidence, matched };
}

function* stages<M>(
  bytes: Uint8Array,
  nonce: Uint8Array,
  repo: string,
  editionFloor: number,
  pin: (measured: Registers) => M,
  nowSecs: number,
  options: VerifyOptions,
): Generator<VerificationStep, { evidence: RouterEvidence; matched: M }, void> {
  yield "document";
  if (!isValidRepo(repo)) fail("policy", "trusted repository must be owner/name");
  const document = checkDocument(bytes, nonce);
  if (document.cpuFormat !== TDX_QUOTE_V1) fail("policy", "expected a TDX quote");
  if (document.deviceCount !== 0) fail("policy", "the router carries no device evidence");

  yield "signatures";
  const signed = verifySignatures(document.quote, document.collateral, nowSecs, options.rootDer);
  const quote = signed.quote;

  yield "collateral";
  const dcap = verifyCollateral(signed, nowSecs);
  const floor = Math.max(MINIMUM_EVAL, editionFloor);
  for (const [name, edition] of [["TCB info", dcap.editions.tcbInfo], ["QE identity", dcap.editions.qeIdentity]] as const) {
    if (edition < floor) {
      throw new VerificationError("policy", `${name} edition ${edition} is below ${floor}`, "edition-below-floor");
    }
  }

  yield "tdFields";
  reportDataMatches(quote, document.reportData);
  launchInputsAreZero(quote.td);
  appraiseTdx(quote.td, quote.version, quote.qeVendorId);

  yield "measurements";
  const measured: Registers = {
    mrtd: hex(quote.td.mrTd),
    rtmrs: quote.td.rtmrs.map(hex) as [string, string, string, string],
  };
  const code = verifyCodeBundle(document.collateral, repo, options.sigstore);
  if (code.rtmr1 !== measured.rtmrs[1] || code.rtmr2 !== measured.rtmrs[2]) {
    fail("provenance", "code measurements do not match the quote");
  }
  const hardware = matchHardware(document.collateral, measured.mrtd, measured.rtmrs[0], options.sigstore);
  const matched = pin(measured);
  return {
    evidence: {
      tlsPublicKey: document.tlsPublicKey,
      hpkePublicKey: document.hpkePublicKey,
      mrtd: measured.mrtd,
      rtmrs: measured.rtmrs,
      hardware,
      releaseDigest: code.digest,
      releaseTag: code.tag,
      codeMeasurement: {
        type: "https://tinfoil.sh/predicate/snp-tdx-multiplatform/v1",
        registers: [code.snp, code.rtmr1, code.rtmr2],
      },
      tcbStatus: dcap.tcbStatus,
      collateralExpiresAt: dcap.collateralExpiresAt,
      fmspc: dcap.fmspc,
      editions: dcap.editions,
    },
    matched,
  };
}

function verifyCodeBundle(collateral: CollateralEntry[], repo: string, roots?: SigstoreRoots) {
  const entry = collateral.find((item) => item.role === "reference-values" && item.format === SIGSTORE_CODE_V1);
  if (entry === undefined) fail("provenance", "missing code provenance");
  const claimed = string(entry.data.repo);
  if (claimed !== repo) fail("provenance", `collateral names ${claimed}, not ${repo}`);
  const tag = string(entry.data.tag);
  const digest = string(entry.data.digest);
  return verifyCode(entry.data.sigstore_bundle, repo, tag.length === 0 ? undefined : tag, digest, roots);
}

function matchHardware(collateral: CollateralEntry[], mrtd: string, rtmr0: string, roots?: SigstoreRoots): string {
  const entry = collateral.find((item) => item.role === "reference-values" && item.format === SIGSTORE_HARDWARE_V1);
  if (entry === undefined) fail("provenance", "missing hardware measurements");
  if (entry.data.repo !== HARDWARE_REPO) fail("provenance", "unexpected hardware catalog publisher");
  const digest = string(entry.data.digest);
  const measurements = verifyHardware(entry.data.sigstore_bundle, HARDWARE_REPO, digest, roots);
  const match = measurements.find((item) => {
    const profile = item.name.split("@")[0] ?? "";
    return PROFILES.includes(profile) && item.mrtd === mrtd && item.rtmr0 === rtmr0;
  });
  if (match === undefined) fail("policy", "firmware matches no accepted router profile");
  return match.name;
}

function string(value: unknown): string {
  if (typeof value !== "string") fail("provenance", "collateral field is not a string");
  return value;
}
