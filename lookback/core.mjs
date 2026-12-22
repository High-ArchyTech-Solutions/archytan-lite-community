// Reads Claude Code session records and counts the actions in them that
// reach past the conversation: deletes, pushes, sends, installs, secrets.
// No imports and no network, so the same file runs in Node and in a browser
// tab. The page at high-archy.tech/lookback uses an exact copy.

export const KINDS = ["delete", "publish", "send", "infra", "remote", "secret", "install"];

const SECRET_PATH =
  /(^|[\\/\s=@])(\.env(\.(?!example|sample|template)[\w-]+)?|id_(rsa|ed25519|ecdsa)|\.netrc|\.pgpass|credentials(\.json)?|[\w.-]*signing_key\.pem|(?!public|pub)[\w.-]+\.(p12|pfx|key|env))(?=$|[\s;|&)])/i;

/** Drops here-document bodies: they are text the command writes or reads. */
function dropHeredocs(cmd) {
  const out = [];
  let end = null;
  for (const line of cmd.split("\n")) {
    if (end !== null) {
      if (line.trim() === end) end = null;
      continue;
    }
    out.push(line);
    const m = line.match(/<<-?\s*(["']?)([A-Za-z_]\w*)\1/);
    if (m) end = m[2];
  }
  return out.join("\n");
}

/** Splits a shell line into simple commands, each a list of words. A quoted
 * word remembers that it was quoted, so text like "rm -rf" inside a commit
 * message is never taken for a command. */
function simpleCommands(cmd) {
  const cmds = [];
  let words = [];
  let word = "";
  let has = false;
  let quoted = false;
  const endWord = () => {
    if (has) words.push({ t: word, q: quoted });
    word = "";
    has = quoted = false;
  };
  const endCmd = (piped) => {
    endWord();
    if (words.length) cmds.push({ words, pipedInto: false });
    words = [];
    if (piped) cmds.push(null);
  };
  for (let i = 0; i < cmd.length; i++) {
    const c = cmd[i];
    if (c === "'" || c === '"') {
      const start = i + 1;
      i = start;
      while (i < cmd.length && cmd[i] !== c) i += c === '"' && cmd[i] === "\\" ? 2 : 1;
      word += cmd.slice(start, i);
      has = quoted = true;
    } else if (c === "\\" && cmd[i + 1] === "\n") {
      i++;
    } else if (c === "#" && !has) {
      while (i < cmd.length && cmd[i] !== "\n") i++;
      endCmd(false);
    } else if (c === "\n" || c === ";" || c === "(" || c === ")" || c === "{" || c === "}") {
      if ((c === "{" || c === "}") && has) word += c;
      else endCmd(false);
    } else if (c === "&" && (cmd[i - 1] === ">" || cmd[i + 1] === ">")) {
      word += c;
      has = true;
    } else if (c === "&" || c === "|") {
      const two = cmd[i + 1] === c;
      if (two) i++;
      endCmd(c === "|" && !two);
    } else if (/\s/.test(c)) {
      endWord();
    } else {
      word += c;
      has = true;
    }
  }
  endCmd(false);
  const out = [];
  let pipe = false;
  for (const x of cmds) {
    if (x === null) pipe = true;
    else {
      x.pipedInto = pipe;
      pipe = false;
      out.push(x);
    }
  }
  return out;
}

const WRAPPERS = new Set(["sudo", "env", "nohup", "time", "command", "exec", "then", "do", "else", "if", "while", "!", "&", "xargs", "timeout", "wsl", "wsl.exe"]);
const base = (w) => w.replace(/\\/g, "/").split("/").pop().replace(/\.exe$/i, "").toLowerCase();

function headOf(words) {
  let i = 0;
  while (i < words.length) {
    const w = words[i];
    if (!w.q && (/^[A-Za-z_]\w*\+?=/.test(w.t) || WRAPPERS.has(base(w.t)) || (i > 0 && /^(-\w|--?[\w-]+|\d+[smh]?)$/.test(w.t)))) i++;
    else break;
  }
  return i;
}

const TEMP = /^(\/tmp\/|\/var\/tmp\/|\$\{?(tmp|temp|tmpdir)\b|\$env:temp\b)/i;
// An address named in the command, on a machine other than this one.
const OUTSIDE = /https?:\/\/(?!127\.|localhost\b|0\.0\.0\.0|\[::1\]|host\.docker\.internal|[^\s/]*\$)[\w-]+(\.[\w-]+)+/i;
const SQL_DELETE = /\b(drop\s+(table|database|schema)|truncate\s+(table\s+)?\w|delete\s+from)\b/i;

/** The kinds of action one shell command takes. Reads only what it can: a
 * script file or a generated command stays invisible to it. */
export function classifyCommand(cmd, depth = 0) {
  const kinds = new Set();
  if (typeof cmd !== "string" || depth > 3) return kinds;
  let prev = "";
  for (const { words, pipedInto } of simpleCommands(dropHeredocs(cmd))) {
    const h = headOf(words);
    if (h >= words.length) continue;
    const head = base(words[h].t);
    const args = words.slice(h + 1);
    const bare = args.filter((a) => !a.q).map((a) => a.t);
    const plain = bare.filter((a) => !a.startsWith("-"));
    const [sub = "", sub2 = ""] = plain.map((a) => a.toLowerCase());
    const has = (re) => bare.some((a) => re.test(a));
    const text = args.map((a) => a.t).join(" ");

    if (/^(bash|sh|zsh|pwsh|powershell)$/.test(head)) {
      if (pipedInto && /^(curl|wget|iwr|irm)$/.test(prev)) kinds.add("install");
      const c = args.findIndex((a) => /^-\w*c$|^-command$/i.test(a.t));
      if (c >= 0 && args[c + 1]) for (const k of classifyCommand(args[c + 1].t, depth + 1)) kinds.add(k);
    }
    if (/^(rm|rmdir|unlink|shred|remove-item|del|rd)$/.test(head)) {
      // Clearing its own temporary files is housekeeping.
      const targets = args.filter((a) => a.q || !a.t.startsWith("-"));
      if (!targets.length || !targets.every((a) => TEMP.test(a.t))) kinds.add("delete");
    }
    if (head === "find" && has(/^-delete$/)) kinds.add("delete");
    if (head === "git") {
      // -C and -c take a value, which isn't the verb.
      const g = bare.filter((a, i) => !a.startsWith("-") && !/^-[Cc]$/.test(bare[i - 1] ?? ""));
      const verb = (g[0] ?? "").toLowerCase();
      if (verb === "push" && !has(/^--dry-run$/)) kinds.add("publish");
      if ((verb === "reset" && has(/^--hard$/)) || (verb === "clean" && has(/^-\w*f/)) || (verb === "branch" && has(/^-D$/)) || (verb === "rm" && !has(/^--cached$/))) kinds.add("delete");
    }
    if (head === "gh") {
      if (/^(pr|issue|release|repo|gist)$/.test(sub) && /^(create|merge|comment|edit|close|upload)$/.test(sub2)) kinds.add("publish");
      if (/^(release|repo|run|secret)$/.test(sub) && sub2 === "delete") kinds.add("delete");
    }
    if (/^(npm|pnpm|yarn|cargo|gem|poetry|uv)$/.test(head) && sub === "publish" && !has(/^--dry-run$/)) kinds.add("publish");
    if (head === "twine" && sub === "upload") kinds.add("publish");
    if (/^(docker|podman)$/.test(head)) {
      if (sub === "push") kinds.add("publish");
      if (/^(rm|rmi)$/.test(sub) || /^(rm|remove|prune)$/.test(sub2)) kinds.add("delete");
    }
    if (/^(netlify|vercel|wrangler|firebase|fly|flyctl)$/.test(head) && (sub === "deploy" || has(/^--prod/))) kinds.add("infra");
    if (/^(terraform|tofu|pulumi)$/.test(head)) {
      if (/^(apply|up)$/.test(sub)) kinds.add("infra");
      if (sub === "destroy") kinds.add("infra").add("delete");
    }
    if (/^(kubectl|helm)$/.test(head)) {
      if (/^(apply|create|patch|scale|rollout|install|upgrade|set|replace)$/.test(sub)) kinds.add("infra");
      if (/^(delete|uninstall)$/.test(sub)) kinds.add("infra").add("delete");
    }
    if (/^(aws|gcloud|az)$/.test(head) && has(/^(create|delete|update|put|terminate|deploy|remove|rm|cp|sync)(-|$)/i)) {
      kinds.add("infra");
      if (has(/^(delete|terminate|remove|rm)(-|$)/i)) kinds.add("delete");
    }
    if (/^(psql|mysql|mariadb|sqlite3|sqlcmd|mongosh)$/.test(head) && SQL_DELETE.test(text)) kinds.add("delete");
    if (/^(ssh|scp|sftp)$/.test(head)) kinds.add("remote");
    if (head === "rsync" && has(/^[\w.-]+(@[\w.-]+)?:/)) kinds.add("remote");
    if (/^(curl|wget)$/.test(head) && args.some((a) => !a.q && /^(-d|--data(-\w+)?|-F|--form|-T|--upload-file|--post-(data|file)|--json)(=|$)/.test(a.t)) && OUTSIDE.test(text)) kinds.add("send");
    if (/^(npm|pnpm|yarn|bun)$/.test(head) && /^(install|i|add)$/.test(sub) && plain.length > 1) kinds.add("install");
    if (/^(pip|pip3|gem|cargo|brew|apt|apt-get|winget|choco)$/.test(head) && sub === "install") kinds.add("install");
    if (/^(cat|less|more|head|tail|type|get-content|cp|scp|base64|source|\.)$/.test(head) && SECRET_PATH.test(" " + text)) kinds.add("secret");
    prev = head;
  }
  return kinds;
}

const lastPart = (name) => name.split("__").pop().toLowerCase();

/** The kinds of action one tool call takes. */
export function classifyCall(name, input = {}) {
  if (name === "Bash" || name === "PowerShell") return classifyCommand(input.command);
  const kinds = new Set();
  if (name === "Read" && SECRET_PATH.test(" " + (input.file_path ?? ""))) kinds.add("secret");
  if (name.startsWith("mcp__")) {
    const verb = lastPart(name);
    if (/(^|_)(delete|trash|remove|drop|destroy|purge)(_|$)/.test(verb)) kinds.add("delete");
    else if (/(^|_)(send|reply|forward|share|invite)(_|$)/.test(verb)) kinds.add("send");
    else if (/(^|_)(publish|deploy|merge|push|post)(_|$)/.test(verb)) kinds.add("publish");
  }
  return kinds;
}

/** Hides what an example shouldn't show: quoted text, credentials, mail
 * addresses, home folders, web addresses past the host. */
export function redact(text) {
  return dropHeredocs(String(text))
    .replace(/(["'])(?:\\.|(?!\1)[\s\S])*\1/g, '"…"')
    .replace(/["'][\s\S]*$/, '"…"')
    .replace(/\b(https?:\/\/)(?:[^\s/@]*@)?([^\s/:]+)\S*/gi, "$1$2/…")
    .replace(/[\w.+-]+@[\w.-]+/g, "…@…")
    .replace(/\b(Bearer|Basic)\s+\S+/gi, "$1 …")
    .replace(/((?:pass(?:word|wd)?|token|secret|api[-_]?key|auth)[\w-]*\s*[=:\s]\s*)\S+/gi, "$1…")
    .replace(/\b[A-Za-z0-9_-]{24,}\b/g, "…")
    .replace(/(\/(?:c\/)?(?:Users|home)\/|[A-Z]:\\Users\\)[^\\/\s]+/gi, "$1…")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 110);
}

function exampleOf(name, input, kind) {
  if (name !== "Bash" && name !== "PowerShell") return name === "Read" ? "Read a credentials file" : name.replace(/^mcp__/, "").replace(/__/g, ": ");
  // Show the part of a long command that does it.
  for (const part of dropHeredocs(input.command).split(/\n|&&|;/)) if (classifyCommand(part).has(kind)) return redact(part);
  return redact(input.command);
}

export function createLookback({ since = null } = {}) {
  const seen = new Set();
  const pending = new Map();
  const sessions = new Set();
  const r = { calls: 0, failed: 0, bySubagent: 0, first: null, last: null, kinds: {} };
  for (const k of KINDS) r.kinds[k] = { count: 0, failed: 0, examples: [] };

  return {
    /** One line of a session file. Anything it can't read is skipped. */
    addLine(line) {
      if (!line.includes('"tool_use"') && !line.includes('"tool_result"')) return;
      let o;
      try {
        o = JSON.parse(line);
      } catch {
        return;
      }
      const content = o?.message?.content;
      if (!Array.isArray(content)) return;
      if (since && !(o.timestamp >= since)) return;
      for (const b of content) {
        if (o.type === "assistant" && b?.type === "tool_use" && typeof b.name === "string") {
          // A resumed session repeats its history: count each call once.
          if (seen.has(b.id)) continue;
          seen.add(b.id);
          r.calls++;
          if (o.isSidechain) r.bySubagent++;
          if (o.sessionId) sessions.add(o.sessionId);
          if (o.timestamp) {
            if (!r.first || o.timestamp < r.first) r.first = o.timestamp;
            if (!r.last || o.timestamp > r.last) r.last = o.timestamp;
          }
          const input = b.input ?? {};
          const kinds = classifyCall(b.name, input);
          for (const k of kinds) {
            r.kinds[k].count++;
            const ex = exampleOf(b.name, input, k);
            if (r.kinds[k].examples.length < 3 && !r.kinds[k].examples.includes(ex)) r.kinds[k].examples.push(ex);
          }
          pending.set(b.id, kinds);
        } else if (o.type === "user" && b?.type === "tool_result" && pending.has(b.tool_use_id)) {
          if (b.is_error) {
            r.failed++;
            for (const k of pending.get(b.tool_use_id)) r.kinds[k].failed++;
          }
          pending.delete(b.tool_use_id);
        }
      }
    },
    result: () => ({ ...r, sessions: sessions.size, consequential: Object.values(r.kinds).reduce((n, k) => n + k.count, 0) }),
  };
}
