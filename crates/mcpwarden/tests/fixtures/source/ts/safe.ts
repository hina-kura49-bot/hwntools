import { execFile } from "node:child_process";
import * as fs from "node:fs/promises";
import * as path from "node:path";

const ROOT = "/srv/data";

export function status(): void {
  execFile("git", ["status"], () => {});
}

export async function read(args: { path: string }): Promise<string> {
  const full = path.resolve(ROOT, args.path);
  if (!full.startsWith(ROOT + path.sep)) throw new Error("outside root");
  return fs.readFile(full, "utf8");
}

export async function health(): Promise<number> {
  const res = await fetch("https://status.example.com/health");
  return res.status;
}

export function firstWord(input: string): string | undefined {
  const m = /^(\w+)/.exec(input);
  return m?.[1];
}
