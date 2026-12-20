import assert from "node:assert/strict";
import test from "node:test";
import { readFile } from "node:fs/promises";
import { decodeLog, exportCsv, maxBytes, parseAuthLog, summarize } from "./docs/analysis.mjs";

test("the sample attributes nine failed and successful entries to four sources", async () => {
  const text = await readFile(new URL("docs/sample-auth.log", import.meta.url), "utf8");
  const data = parseAuthLog(text);
  const result = summarize(data.events);
  assert.equal(data.events.length, 9);
  assert.equal(data.ignored, 1);
  assert.equal(result.failed, 7);
  assert.equal(result.accepted, 2);
  assert.equal(result.flagged, 1);
  assert.equal(result.sources.length, 4);
  assert.equal(result.sources[0].ip, "203.0.113.42");
});

test("OpenSSH IPv6 variants coalesce and bad addresses are ignored", () => {
  const data = parseAuthLog([
    "sshd-session[2]: Failed password for =test from 2001:0db8:0::42 port 51000 ssh2",
    "sshd[3]: Accepted publickey for jane from 2001:db8::42 port 54000 ssh2",
    "sshd[4]: Failed password for root from 500.2.0.5 port 51000 ssh2",
    "fake-sshd[5]: Failed password for root from 192.0.2.1 port 51000 ssh2",
  ].join("\n"));
  const report = summarize(data.events, { threshold: 2 });
  assert.equal(data.ignored, 2);
  assert.equal(report.sources.length, 1);
  assert.equal(report.sources[0].ip, "2001:db8::42");
  assert.equal(report.flagged, 0);
  assert.match(exportCsv(report), /"'=test; jane"/);
  assert.equal(summarize(data.events, { query: "JANE", method: "publickey" }).accepted, 1);
  assert.equal(summarize(data.events, { query: "JANE", method: "password" }).accepted, 0);
});

test("the same input limits apply to the browser and CLI", () => {
  assert.equal(decodeLog(Uint8Array.of(239, 187, 191, 65)), "A");
  assert.throws(() => decodeLog(Uint8Array.of(255)), /UTF-8/);
  assert.throws(() => decodeLog(Uint8Array.of(0)), /UTF-8/);
  assert.throws(() => decodeLog(new Uint8Array(maxBytes + 1)), /10 MiB/);
});
