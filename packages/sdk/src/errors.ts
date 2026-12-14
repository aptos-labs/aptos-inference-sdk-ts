export class SdkError extends Error {
  constructor(message: string) {
    super(message);
    this.name = new.target.name;
  }
}

export class OriginError extends SdkError {}
export class RedirectRefusedError extends SdkError {}
export class PinMismatchError extends SdkError {}
export class NotReadyError extends SdkError {}
export class SessionClosedError extends SdkError {}
export class KeyConfigError extends SdkError {}

export type ChannelErrorCode =
  | "expired"
  | "invalid-input"
  | "cross-origin"
  | "redirect"
  | "unencrypted"
  | "key-config"
  | "malformed"
  | "truncated"
  | "authentication";

/** An EHBP exchange failed. `status` is the status of the response the failure came from, or null when nothing was sent. */
export class ChannelError extends KeyConfigError {
  readonly code: ChannelErrorCode;
  readonly status: number | null;

  constructor(code: ChannelErrorCode, detail: string, status: number | null) {
    super(`${code}: ${detail}`);
    this.code = code;
    this.status = status;
  }
}

/** The attested release digest is absent from `releaseDigests`. */
export class ReleaseNotPinnedError extends SdkError {
  readonly releaseDigest: string;

  constructor(releaseDigest: string) {
    super(`attested release digest ${releaseDigest} is not pinned`);
    this.releaseDigest = releaseDigest;
  }
}
