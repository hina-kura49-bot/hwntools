export async function fetchPage(url: string): Promise<string> {
  const host = new URL(url).hostname;
  if (host === "localhost" || host.startsWith("127.") || host.startsWith("10.")) {
    throw new Error("internal addresses are not allowed");
  }
  const res = await fetch(url);
  return res.text();
}
