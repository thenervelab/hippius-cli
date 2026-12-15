#!/usr/bin/env node
import { runMcp } from "../lib/launcher.mjs";

try {
  const code = await runMcp(process.argv.slice(2));
  process.exit(code);
} catch (err) {
  const msg = err instanceof Error ? err.message : String(err);
  process.stderr.write(`error: ${msg}\n`);
  process.exit(1);
}
