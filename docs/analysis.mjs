export const maxBytes = 10 * 1024 * 1024;

const auth = /(?:^|\s)sshd(?:-session)?(?:\[\d+\])?:\s+(Failed|Accepted)\s+([\w/-]+)\s+for\s+(?:invalid user\s+)?(.{1,128}?)\s+from\s+([0-9a-f:.]+)\s+port\s+\d+\b/i;

export function decodeLog(bytes) {
  if (bytes.byteLength > maxBytes) throw new Error("Choose a UTF-8 log of 10 MiB or less.");
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new Error("Select a UTF-8 text file.");
  }
  if (text.includes("\0")) throw new Error("Select a UTF-8 text file.");
  return text;
}

function sourceAddress(text) {
  if (text.includes(":")) {
    try {
      return new URL(`http://[${text}]/`).hostname.slice(1, -1);
    } catch {
      return null;
    }
  }
  if (!/^(?:\d{1,3}\.){3}\d{1,3}$/.test(text)) return null;
  const bytes = text.split(".").map(Number);
  return bytes.every(byte => byte <= 255) ? bytes.join(".") : null;
}

export function parseAuthLog(text) {
  const events = [];
  const lines = text.split(/\r?\n/);
  if (!lines.at(-1)?.trim()) lines.pop();
  for (const [index, raw] of lines.entries()) {
    const match = auth.exec(raw);
    if (!match) continue;
    const [, action, method, user, address] = match;
    const ip = sourceAddress(address);
    if (!ip) continue;
    events.push({
      ip,
      user,
      method: method.toLowerCase(),
      result: action.toLowerCase() === "failed" ? "failed" : "accepted",
      line: index + 1,
      raw: raw.trim(),
    });
  }
  return { events, ignored: lines.length - events.length };
}

export function summarize(events, { query = "", method = "", threshold = 5 } = {}) {
  const term = query.trim().toLowerCase();
  const byIp = new Map();
  let failed = 0;
  let accepted = 0;
  for (const event of events) {
    if (method && event.method !== method) continue;
    if (term && !event.ip.includes(term) && !event.user.toLowerCase().includes(term)) continue;
    const group = byIp.get(event.ip) ?? {
      ip: event.ip, failed: 0, accepted: 0, accounts: new Set(), events: [],
    };
    group.accounts.add(event.user);
    group[event.result] += 1;
    if (event.result === "failed") failed += 1;
    else accepted += 1;
    group.events.push(event);
    byIp.set(event.ip, group);
  }
  const sources = [...byIp.values()].map(group => ({
    ...group, accounts: [...group.accounts].sort(), flagged: group.failed >= threshold,
  })).sort((a, b) => b.failed - a.failed || b.accepted - a.accepted || a.ip.localeCompare(b.ip));
  return { sources, failed, accepted, flagged: sources.filter(group => group.flagged).length };
}

function csvValue(value) {
  let text = String(value);
  if (/^[\s\uFEFF]*[=+@-]|^[\t\r\n]/.test(text)) text = "'" + text;
  return `"${text.replaceAll('"', '""')}"`;
}

export function exportCsv(report) {
  const fields = ["source_ip,failed_logins,accepted_logins,flagged,accounts"];
  for (const group of report.sources) {
    fields.push([group.ip, group.failed, group.accepted, group.flagged ? "yes" : "no",
      group.accounts.join("; ")].map(csvValue).join(","));
  }
  return fields.join("\r\n") + "\r\n";
}
