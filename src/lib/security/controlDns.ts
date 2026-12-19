import { Resolver } from "node:dns/promises";
import { CONTROL_PREFIX, controlDnsAllowed, matchesControlTxt } from "@/lib/domain/targetControlPolicy";

let activeQueries = 0;
const MAX_ACTIVE = 4;

/** Only a single TXT lookup through the deployment's configured resolver. */
export async function observeDnsControl(hostname: string, nonce: string, configured: string | undefined): Promise<boolean> {
  if (!controlDnsAllowed(hostname, configured)) throw new Error("DNS verification unavailable for this hostname.");
  if (activeQueries >= MAX_ACTIVE) throw new Error("DNS verification busy.");
  const resolver = new Resolver({ timeout: 2000, tries: 1 });
  activeQueries++;
  const deadline = setTimeout(() => resolver.cancel(), 5000);
  try {
    const records = await resolver.resolveTxt(`${CONTROL_PREFIX}${hostname}.`);
    return matchesControlTxt(records, nonce);
  } finally {
    clearTimeout(deadline);
    activeQueries--;
  }
}
