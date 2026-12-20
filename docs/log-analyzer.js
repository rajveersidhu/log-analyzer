"use strict";

const maxBytes = 512 * 1024;
const maxSourcesShown = 25;
const failurePattern = /\bsshd(?:-session)?(?:\[\d+\])?:\s+Failed password for (?:invalid user )?(\S+) from ([\dA-Fa-f:.]+) port \d+\b/;
const byId = id => document.getElementById(id);
const form = byId("analyze");
const input = byId("log-input");
const fileInput = byId("log-file");
const minimum = byId("threshold");
const error = byId("input-error");
const findings = byId("findings");
const exportButton = byId("export");
let report = [];

function normalizeIP(ip) {
  try {
    if (ip.includes(":")) return new URL(`http://[${ip}]/`).hostname.slice(1, -1);
    const parts = ip.split(".");
    if (parts.length === 4 && parts.every(part => /^\d{1,3}$/.test(part) && Number(part) <= 255)) {
      return parts.map(Number).join(".");
    }
  } catch {}
  return "";
}

function analyze(text, threshold) {
  const groups = new Map();
  let matched = 0;
  for (const line of text.split(/\r?\n/)) {
    const match = line.match(failurePattern);
    if (!match) continue;
    const [, username, address] = match;
    const ip = normalizeIP(address);
    if (!ip) continue;
    if (!groups.has(ip)) groups.set(ip, { ip, count: 0, users: new Set(), records: [] });
    const group = groups.get(ip);
    group.count += 1;
    group.users.add(username);
    if (group.records.length < 5) group.records.push(line);
    matched += 1;
  }
  const sources = [...groups.values()]
    .map(group => ({ ...group, flagged: group.count >= threshold }))
    .sort((a, b) => b.count - a.count || a.ip.localeCompare(b.ip));
  return { sources, matched };
}

function findingRow(group) {
  const item = document.createElement("li");
  const header = document.createElement("div");
  header.className = "record-header";
  const title = document.createElement("h3");
  title.textContent = group.ip;
  const label = document.createElement("span");
  label.className = group.flagged ? "badge high" : "badge";
  label.textContent = group.flagged ? `${group.count} failures · flagged` : `${group.count} ${group.count === 1 ? "failure" : "failures"}`;
  header.append(title, label);

  const accounts = document.createElement("p");
  accounts.className = "meta";
  const users = [...group.users];
  accounts.textContent = `${users.length === 1 ? "Account" : "Accounts"}: ${users.slice(0, 8).join(", ")}${users.length > 8 ? ` + ${users.length - 8} more` : ""}`;
  const details = document.createElement("details");
  const summary = document.createElement("summary");
  summary.textContent = group.count > group.records.length ? "First 5 matching lines" : "Matching log lines";
  const lines = document.createElement("pre");
  lines.textContent = group.records.join("\n");
  details.append(summary, lines);
  item.append(header, accounts, details);
  return item;
}

function render() {
  if (new TextEncoder().encode(input.value).length > maxBytes) {
    error.textContent = "Choose a plain-text log under 512 KB.";
    return;
  }
  const threshold = minimum.valueAsNumber;
  const { sources, matched } = analyze(input.value, threshold);
  report = sources;
  error.textContent = "";
  byId("failure-count").textContent = matched;
  byId("source-count").textContent = sources.length;
  byId("flagged-count").textContent = sources.filter(source => source.flagged).length;
  byId("analysis-status").textContent = sources.length
    ? `Showing ${Math.min(sources.length, maxSourcesShown)} of ${sources.length} sources. Flag threshold is ${threshold} failures per IP.`
    : "No OpenSSH password failures matched. Check that your input contains plain-text sshd entries.";
  findings.replaceChildren(...sources.slice(0, maxSourcesShown).map(findingRow));
  exportButton.hidden = !sources.length;
}

function csvCell(value) {
  const string = String(value);
  const escaped = /^[\s\uFEFF]*[=+@-]/.test(string) || /^[\t\r\n]/.test(string) ? `'${string}` : string;
  return `"${escaped.replaceAll('"', '""')}"`;
}

form.addEventListener("submit", event => {
  event.preventDefault();
  render();
});

const sampleButton = byId("sample");
let sampleRequest;

async function loadSample() {
  const previousInput = input.value;
  sampleButton.disabled = true;
  try {
    sampleRequest ??= fetch("sample-auth.log").then(response => {
      if (!response.ok) throw new Error("Sample log unavailable");
      return response.text();
    });
    const sample = await sampleRequest;
    if (input.value !== previousInput) return;
    fileInput.value = "";
    input.value = sample.trimEnd();
    if (form.reportValidity()) render();
  } catch {
    sampleRequest = null;
    error.textContent = "The sample log couldn’t load. Try again or paste your own SSH log.";
  } finally {
    sampleButton.disabled = false;
  }
}

sampleButton.addEventListener("click", loadSample);

fileInput.addEventListener("change", async () => {
  const file = fileInput.files[0];
  if (!file) return;
  if (file.size > maxBytes) {
    error.textContent = "Choose a plain-text log under 512 KB.";
    return;
  }
  try {
    const contents = await file.text();
    if (fileInput.files[0] !== file) return;
    if (contents.includes("\0") || contents.includes("\uFFFD")) {
      error.textContent = "Choose a UTF-8 plain-text log.";
      return;
    }
    error.textContent = "";
    input.value = contents;
    if (form.reportValidity()) render();
  } catch {
    if (fileInput.files[0] === file) error.textContent = "The file couldn’t be read. Try pasting the log lines instead.";
  }
});

exportButton.addEventListener("click", () => {
  const lines = ["source_ip,failed_logins,flagged,accounts", ...report.map(group =>
    [group.ip, group.count, group.flagged ? "Yes" : "No", [...group.users].join("; ")].map(csvCell).join(",")
  )];
  const url = URL.createObjectURL(new Blob([lines.join("\r\n") + "\r\n"], { type: "text/csv;charset=utf-8" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = "ssh-findings.csv";
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});

loadSample();
