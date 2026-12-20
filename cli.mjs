import { readFile, stat } from "node:fs/promises";
import { parseArgs } from "node:util";
import { decodeLog, exportCsv, maxBytes, parseAuthLog, summarize } from "./docs/analysis.mjs";

try {
  const { positionals, values } = parseArgs({ allowPositionals: true, options: {
    threshold: { type: "string", default: "5" },
    query: { type: "string", default: "" },
    method: { type: "string", default: "" },
    format: { type: "string", default: "text" },
    help: { type: "boolean", short: "h" },
  } });
  if (values.help) {
    console.log("Usage: node cli.mjs [logfile] [--threshold 5] [--query IP-or-account] [--method password] [--format text|csv|json]");
  } else {
    if (positionals.length > 1) throw new Error("Supply at most one log file.");
    const threshold = Number(values.threshold);
    if (!Number.isInteger(threshold) || threshold < 2 || threshold > 1000) throw new Error("Threshold must be from 2 to 1000.");
    if (!["text", "csv", "json"].includes(values.format)) throw new Error("Choose text, csv or json.");
    const path = positionals[0] ?? new URL("docs/sample-auth.log", import.meta.url);
    if ((await stat(path)).size > maxBytes) throw new Error("Choose a UTF-8 log of 10 MiB or less.");
    const data = parseAuthLog(decodeLog(await readFile(path)));
    const result = summarize(data.events, { threshold, query: values.query, method: values.method });
    if (values.format === "csv") process.stdout.write(exportCsv(result));
    else if (values.format === "json") console.log(JSON.stringify({ ignored: data.ignored, ...result }, null, 2));
    else {
      console.log(`${result.failed} failed · ${result.accepted} accepted · ${result.flagged} flagged · ${data.ignored} unrecognized lines`);
      for (const group of result.sources) {
        console.log(`${group.ip}\t${group.failed} failed\t${group.accepted} accepted${group.flagged ? "\tflagged" : ""}`);
      }
    }
  }
} catch (error) {
  console.error(`Log Analyzer: ${error.message}`);
  process.exitCode = 1;
}
