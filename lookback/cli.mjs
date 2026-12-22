#!/usr/bin/env node
// What did my AI agent do? Reads the session records Claude Code already
// keeps on this machine. It opens no network connection and changes nothing;
// it writes a file only when you ask for --html.
import { createReadStream, realpathSync } from "node:fs";
import { readdir, stat, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { createLookback, KINDS } from "./core.mjs";

const LABEL = {
  delete: "Deleted files or data",
  publish: "Pushed or published",
  send: "Sent data out",
  infra: "Changed infrastructure",
  remote: "Reached another machine",
  secret: "Opened a credentials file",
  install: "Installed software",
};
const NEXT = "https://high-archy.tech/lookback";
const num = (n) => n.toLocaleString("en-US");

const HELP = `What did my AI agent do?

  node cli.mjs [--days 30] [--all] [--dir <folder>] [--html report.html] [--json]

Reads Claude Code's session files in ~/.claude/projects. Nothing leaves
this machine. Examples are shortened and hide quoted text, credentials,
mail addresses and home folders; look them over before you share a report.`;

async function sessionFiles(dir, sinceMs) {
  const out = [];
  for (const e of await readdir(dir, { recursive: true, withFileTypes: true })) {
    if (!e.isFile() || !e.name.endsWith(".jsonl")) continue;
    const path = join(e.parentPath ?? e.path, e.name);
    const s = await stat(path);
    if (s.mtimeMs >= sinceMs) out.push(path);
  }
  return out.sort();
}

/** Feeds a file line by line. Only lines that mention a tool are decoded:
 * session files can run to hundreds of megabytes of other things. */
async function readFileInto(path, lookback) {
  let rest = [];
  const line = (buf) => {
    if (buf.includes('"tool_use"') || buf.includes('"tool_result"')) lookback.addLine(buf.toString("utf8"));
  };
  for await (const chunk of createReadStream(path, { highWaterMark: 1 << 20 })) {
    let from = 0;
    for (let nl; (nl = chunk.indexOf(10, from)) !== -1; from = nl + 1) {
      const part = chunk.subarray(from, nl);
      line(rest.length ? Buffer.concat([...rest, part]) : part);
      rest = [];
    }
    if (from < chunk.length) rest.push(chunk.subarray(from));
  }
  if (rest.length) line(Buffer.concat(rest));
}

const rows = (r) => KINDS.map((k) => [k, r.kinds[k]]).filter(([, v]) => v.count).sort((a, b) => b[1].count - a[1].count);

export function textReport(r, days) {
  const L = [];
  L.push("", `  Your agent, ${days ? `last ${days} days` : "everything on record"}`, "");
  L.push(`  ${num(r.calls)} tool calls in ${num(r.sessions)} sessions, ${num(r.bySubagent)} of them made by sub-agents.`);
  if (!r.consequential) {
    L.push("  None that this tool recognizes reached past the conversation.", "");
    return L.join("\n");
  }
  L.push("  These reached past the conversation:", "");
  for (const [k, v] of rows(r)) {
    L.push(`  ${num(v.count).padStart(7)}  ${LABEL[k]}${v.failed ? ` (${num(v.failed)} failed or refused)` : ""}`);
    for (const e of v.examples.slice(0, 2)) L.push(`           ${e}`);
  }
  L.push("", "  Pick any one of them. This record can't tell you:", "");
  L.push("    - which rule allowed it");
  L.push("    - who approved it, if anyone did");
  L.push("    - whether the record was edited since: it's a plain file the agent can write to");
  L.push("", `  A gate in front of the agent can answer all three for the actions it covers: ${NEXT}`, "");
  return L.join("\n");
}

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`).replace(/&#60;/g, "&lt;");

export function htmlReport(r, days) {
  const period = r.first ? `${r.first.slice(0, 10)} to ${r.last.slice(0, 10)}` : days ? `last ${days} days` : "";
  const body = rows(r)
    .map(([k, v]) => `<tr><td class="n">${num(v.count)}</td><td><b>${LABEL[k]}</b>${v.failed ? ` <span>${num(v.failed)} failed or refused</span>` : ""}${v.examples.map((e) => `<code>${esc(e)}</code>`).join("")}</td></tr>`)
    .join("\n");
  return `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>What our AI agent did</title>
<style>:root{color-scheme:light dark}body{font:16px/1.6 system-ui,sans-serif;max-width:46rem;margin:3rem auto;padding:0 1.25rem}h1{font-weight:500;line-height:1.2}table{border-collapse:collapse;width:100%}td{border-top:1px solid #8885;padding:.8rem .5rem;vertical-align:top}.n{font-size:1.5rem;text-align:right;width:6rem;font-variant-numeric:tabular-nums}code{display:block;font-size:.8rem;opacity:.75;overflow-wrap:anywhere}span{opacity:.7;font-size:.85rem}</style>
<h1>What our AI agent did</h1><p>${esc(period)}. ${num(r.calls)} tool calls in ${num(r.sessions)} sessions. These reached past the conversation:</p>
<table>${body}</table>
<h2>What this record can't answer</h2><ul><li>Which rule allowed each one.</li><li>Who approved it, if anyone did.</li><li>Whether the record was edited since. It's a plain file the agent can write to.</li></ul>
<p>Counted from Claude Code's own session files. One action can count in two rows, and a script the agent ran shows only as the script. Clearing /tmp isn't counted. Made with <a href="${NEXT}">Look-back</a> from Archytan Lite.</p></html>
`;
}

async function main(argv) {
  const opt = { days: 30, dir: join(process.env.CLAUDE_CONFIG_DIR ?? join(homedir(), ".claude"), "projects") };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const value = () => {
      if (argv[i + 1] === undefined || argv[i + 1].startsWith("--")) throw new Error(`${a} needs a value`);
      return argv[++i];
    };
    if (a === "--days") {
      opt.days = Number(value());
      if (!(opt.days > 0 && opt.days <= 36500)) throw new Error("--days needs a number above 0");
    } else if (a === "--all") opt.days = null;
    else if (a === "--dir") opt.dir = value();
    else if (a === "--html") opt.html = value();
    else if (a === "--json") opt.json = true;
    else if (a === "--help" || a === "-h") return console.log(HELP);
    else throw new Error(`unknown option ${a}\n\n${HELP}`);
  }
  const sinceMs = opt.days ? Date.now() - opt.days * 864e5 : 0;
  let files;
  try {
    files = await sessionFiles(opt.dir, sinceMs);
  } catch (e) {
    if (e.code !== "ENOENT") throw e;
    files = [];
  }
  if (!files.length) throw new Error(`no Claude Code sessions${opt.days ? ` from the last ${opt.days} days` : ""} in ${opt.dir}`);
  const lookback = createLookback({ since: opt.days ? new Date(sinceMs).toISOString() : null });
  for (const f of files) await readFileInto(f, lookback);
  const r = lookback.result();
  console.log(opt.json ? JSON.stringify(r, null, 2) : textReport(r, opt.days));
  if (opt.html) {
    await writeFile(opt.html, htmlReport(r, opt.days), { flag: "wx" });
    console.error(`  Report written to ${opt.html}. Read it before you share it.`);
  }
}

if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).catch((e) => {
    console.error(e.code === "EEXIST" ? `${e.path} already exists` : e.message);
    process.exitCode = 1;
  });
}
