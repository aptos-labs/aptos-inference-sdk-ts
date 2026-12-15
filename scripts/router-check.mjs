import { SecureClient } from "../packages/sdk/dist/index.js";

function describe(error) {
  const parts = [];
  for (let cause = error; cause !== undefined; cause = cause instanceof Error ? cause.cause : undefined) {
    parts.push(cause instanceof Error ? `${cause.name}: ${cause.message || cause.code}` : String(cause));
  }
  return parts.join(" <- ");
}

function annotate(level, transport, message) {
  const data = message.replaceAll("%", "%25").replaceAll("\r", "%0D").replaceAll("\n", "%0A");
  console.log(`::${level} title=Router readiness (${transport})::${data}`);
}

for (const transport of ["tls", "ehbp"]) {
  const client = new SecureClient({ transport });
  try {
    await client.ready();
    const document = client.getVerificationDocument();
    annotate("notice", transport, `${document.enclaveHost} attested release ${document.releaseTag ?? "(untagged)"} with digest ${document.releaseDigest}`);
  } catch (error) {
    process.exitCode = 1;
    annotate("error", transport, describe(error));
  }
}
