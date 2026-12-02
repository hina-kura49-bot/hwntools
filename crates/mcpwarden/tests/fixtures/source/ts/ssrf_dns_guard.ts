import dns from "node:dns/promises";

const BLOCKED = ["localhost", "127.0.0.1", "169.254.169.254"];

export async function safeFetch(url: string): Promise<string> {
  const host = new URL(url).hostname;
  if (BLOCKED.includes(host)) throw new Error("blocked");
  const { address } = await dns.lookup(host);
  if (address.startsWith("10.") || address.startsWith("192.168.")) throw new Error("blocked");
  // The request below resolves the name again: classic DNS rebinding window.
  const res = await fetch(url);
  return res.text();
}
