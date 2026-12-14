---
"@aptos-labs/inference-verifier": minor
---

Run without Node.js APIs. The verifier now uses `@noble/curves`, `@noble/hashes`, and its own X.509 and revocation-list reader in place of `node:crypto`, `Buffer`, and `@peculiar/x509`, so it also runs in React Native.

Add `verifyRouterSteps` and `RouterPolicy`. A policy requires RTMR1 and RTMR2 to match one approved release pair, MRTD and RTMR0 to match one approved hardware pair, and both signed editions to meet `editionFloor`. Verification yields its steps (`document`, `signatures`, `collateral`, `tdFields`, `measurements`) as it runs. `RouterEvidence` adds `fmspc` and `editions`. `VerificationError` adds a stable `code` and, for pin failures, the `measured` registers.

The QE identity edition must now meet the minimum of 19 that already applied to the TCB info.

Export `./package.json` so applications can read the installed version. The main entry now also resolves for `require` and other non-`import` conditions, so CommonJS tools such as Jest can load it.
