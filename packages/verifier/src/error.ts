export type VerificationCategory =
  | "envelope"
  | "encoding"
  | "dcap"
  | "tdx"
  | "provenance"
  | "policy";

/** Stable reasons a caller can branch on. Every other failure is `verification-failed`. */
export type VerificationCode =
  | "verification-failed"
  | "edition-below-floor"
  | "release-not-pinned"
  | "hardware-not-pinned";

export interface Registers {
  mrtd: string;
  rtmrs: [string, string, string, string];
}

export class VerificationError extends Error {
  readonly category: VerificationCategory;
  readonly code: VerificationCode;
  /** The verified quote registers, set only for the pin failures. */
  readonly measured: Registers | null;

  constructor(
    category: VerificationCategory,
    message: string,
    code: VerificationCode = "verification-failed",
    measured: Registers | null = null,
  ) {
    super(message);
    this.name = "VerificationError";
    this.category = category;
    this.code = code;
    this.measured = measured;
  }
}

export function fail(category: VerificationCategory, message: string): never {
  throw new VerificationError(category, message);
}
