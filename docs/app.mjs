import { exportCsv, maxBytes, summarize } from "./analysis.mjs";

const $ = selector => document.querySelector(selector);
const pageSize = 12;
const worker = new Worker("worker.mjs", { type: "module" });
const tbody = $("#sources");
const reportPanel = $("#report");
let parsed = { events: [], ignored: 0 };
let output = { sources: [] };
let upload = 0;
let currentPage = 0;
let selectedIp = "";
let lastValidThreshold = 5;

function message(text, error = false) {
  $("#notice").textContent = text;
  $("#notice").dataset.error = String(error);
}

function inspect(group) {
  $("#selection").textContent = group ? group.ip : "Source details";
  $("#accounts").textContent = group
    ? `Accounts (${group.accounts.length}): ${group.accounts.slice(0, 15).join(", ")}${group.accounts.length > 15 ? " …" : ""} · Showing the last ${Math.min(24, group.events.length)} of ${group.events.length} entries.`
    : "Select a source to view its accounts and entries.";
  $("#entries").replaceChildren(...(group?.events.slice(-24).reverse() ?? []).map(event => {
    const row = document.createElement("li");
    const label = document.createElement("strong");
    label.textContent = `Line ${event.line} · ${event.result} · ${event.method}`;
    const details = document.createElement("div");
    details.textContent = event.raw;
    row.append(label, details);
    return row;
  }));
}

function renderPage() {
  const maxPage = Math.max(0, Math.ceil(output.sources.length / pageSize) - 1);
  currentPage = Math.min(currentPage, maxPage);
  const visible = output.sources.slice(currentPage * pageSize, (currentPage + 1) * pageSize);
  tbody.replaceChildren(...visible.map(group => {
    const row = document.createElement("tr");
    const source = row.insertCell();
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = group.ip;
    button.setAttribute("aria-pressed", String(group.ip === selectedIp));
    button.addEventListener("click", () => {
      selectedIp = group.ip;
      tbody.querySelector('[aria-pressed="true"]')?.setAttribute("aria-pressed", "false");
      button.setAttribute("aria-pressed", "true");
      inspect(group);
      if (matchMedia("(max-width: 760px)").matches) $("#selection").focus();
    });
    source.append(button);
    row.insertCell().textContent = group.failed.toLocaleString();
    row.insertCell().textContent = group.accepted.toLocaleString();
    const flag = row.insertCell();
    flag.textContent = group.flagged ? "Flagged" : "—";
    flag.classList.toggle("flag", group.flagged);
    return row;
  }));
  if (!visible.length) {
    const row = tbody.insertRow();
    const cell = row.insertCell();
    cell.colSpan = 4;
    cell.textContent = "No sources match these filters.";
  }
  $("#previous").disabled = currentPage === 0;
  $("#next").disabled = currentPage >= maxPage;
  $("#page-label").textContent = output.sources.length ? `Page ${currentPage + 1} of ${maxPage + 1}` : "0 sources";
  inspect(output.sources.find(group => group.ip === selectedIp));
}

function filter() {
  const threshold = $("#threshold");
  const valid = threshold.validity.valid;
  threshold.setAttribute("aria-invalid", String(!valid));
  $("#threshold-error").textContent = valid ? "" : `Enter 2–1,000. Using ${lastValidThreshold.toLocaleString()}.`;
  if (valid) lastValidThreshold = threshold.valueAsNumber;
  const report = summarize(parsed.events, { query: $("#query").value, method: $("#method").value,
    threshold: lastValidThreshold });
  output = { ...report, sources: $("#flagged").checked ? report.sources.filter(group => group.flagged) : report.sources };
  const [failed, accepted] = $("#flagged").checked
    ? output.sources.reduce(([f, a], group) => [f + group.failed, a + group.accepted], [0, 0])
    : [report.failed, report.accepted];
  $("#metrics").replaceChildren(...[
    ["Failed", failed], ["Accepted", accepted], ["Source IPs", output.sources.length], ["Flagged", report.flagged],
  ].map(([label, value]) => {
    const metric = document.createElement("div");
    metric.className = "metric";
    const count = document.createElement("strong");
    count.textContent = value.toLocaleString();
    const text = document.createElement("span");
    text.textContent = label;
    metric.append(count, text);
    return metric;
  }));
  if (!output.sources.some(group => group.ip === selectedIp)) selectedIp = output.sources[0]?.ip ?? "";
  currentPage = 0;
  $("#csv").disabled = !output.sources.length;
  renderPage();
}

function analyze(input, name) {
  const id = ++upload;
  if (input instanceof Blob && input.size > maxBytes) {
    message("Choose a UTF-8 log of 10 MiB or less.", true);
    return;
  }
  message(`Reading ${name}…`);
  worker.postMessage({ id, input, name });
}

worker.addEventListener("message", ({ data }) => {
  if (data.id !== upload) return;
  if (data.error) {
    message(data.error, true);
    return;
  }
  parsed = data;
  const methods = [...new Set(parsed.events.map(event => event.method))].sort();
  $("#method").replaceChildren(new Option("All methods", ""), ...methods.map(method => new Option(method)));
  $("#query").value = "";
  $("#flagged").checked = false;
  selectedIp = "";
  $("#dataset").textContent = `${data.name} · ${data.ignored.toLocaleString()} unrecognized ${data.ignored === 1 ? "line" : "lines"}`;
  reportPanel.hidden = false;
  const count = parsed.events.length;
  message(`Analysis complete. ${count.toLocaleString()} authentication ${count === 1 ? "event" : "events"} recognized.`);
  filter();
});
worker.addEventListener("error", () => message("The analysis worker couldn’t start. Reload the app and try again.", true));

$("#paste").addEventListener("submit", event => {
  event.preventDefault();
  if ($("#text").value.trim()) analyze($("#text").value, "Pasted text");
  else message("Paste at least one log line to analyze.", true);
});
$("#file").addEventListener("change", event => {
  const file = event.target.files[0];
  if (file) analyze(file, file.name);
  event.target.value = "";
});
$("#sample").addEventListener("click", async () => {
  const button = $("#sample");
  const intent = ++upload;
  button.disabled = true;
  try {
    const response = await fetch("sample-auth.log");
    if (!response.ok) throw new Error("Sample unavailable");
    const content = await response.text();
    if (intent === upload) analyze(content, "Sample log");
  } catch {
    if (intent === upload) message("Couldn’t load the sample log. Try again or choose a text file.", true);
  } finally {
    button.disabled = false;
  }
});
for (const selector of ["#query", "#threshold", "#flagged", "#method"]) $(selector).addEventListener("input", filter);
$("#previous").addEventListener("click", () => { currentPage -= 1; renderPage(); });
$("#next").addEventListener("click", () => { currentPage += 1; renderPage(); });
$("#csv").addEventListener("click", () => {
  const url = URL.createObjectURL(new Blob([exportCsv(output)], { type: "text/csv; charset=utf-8" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = "ssh-source-report.csv";
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
});
