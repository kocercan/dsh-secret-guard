#!/usr/bin/env node
'use strict';

/**
 * secret-guard — hook-based secret protection for coding agents.
 *
 * Works as a PreToolUse / PostToolUse command hook for:
 *   - DeepSeek Harness (dsh) via @deepseek-ai/dsh-hooks-claude-code
 *   - Claude Code (same hook JSON format)
 *
 * PreToolUse  : blocks access to secret files and secret-reading shell commands.
 * PostToolUse : blocks tool output that appears to contain a secret, so the
 *               value never reaches the model.
 *
 * The guard never prints or logs secret values; findings are reported by type only.
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const VERSION = '0.2.0';

/* ---------------------------------------------------------------------------
 * Configuration
 * ------------------------------------------------------------------------- */

const DEFAULT_CONFIG = Object.freeze({
  /** Disable everything (env: SECRET_GUARD_DISABLE=1). */
  disabled: false,
  preToolUse: true,
  postToolUse: true,
  /** Audit log file (JSONL). Env: SECRET_GUARD_LOG. Only metadata is written. */
  logFile: null,
  /** Extra path deny rules (regex strings, matched against the resolved path). */
  extraDenyPaths: [],
  /** Path allow rules (regex strings). Evaluated before every deny rule. */
  allowPaths: [],
  /** Extra per-line secret patterns (regex strings, case-sensitive). */
  extraSecretPatterns: [],
  /** Per-line allow rules (regex strings). A matching line is skipped. */
  allowLinePatterns: [],
  /** Extra shell command deny rules (regex strings). */
  extraDeniedCommands: [],
});

function isObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function expandHome(p) {
  if (typeof p !== 'string' || p === '') return p;
  if (p === '~') return os.homedir();
  if (p.startsWith('~/')) return path.join(os.homedir(), p.slice(2));
  return p;
}

function compileList(patterns) {
  const compiled = [];
  for (const item of patterns || []) {
    if (typeof item !== 'string' || item === '') continue;
    try {
      compiled.push(new RegExp(item));
    } catch {
      /* invalid user pattern: ignore it */
    }
  }
  return compiled;
}

/** Build a compiled config from plain overrides (used by tests and by loadConfig). */
function makeConfig(overrides = {}) {
  const cfg = { ...DEFAULT_CONFIG, ...(isObject(overrides) ? overrides : {}) };
  cfg._denyPaths = compileList(cfg.extraDenyPaths);
  cfg._allowPaths = compileList(cfg.allowPaths);
  cfg._extraSecret = compileList(cfg.extraSecretPatterns);
  cfg._allowLines = compileList(cfg.allowLinePatterns);
  cfg._deniedCommands = compileList(cfg.extraDeniedCommands);
  return cfg;
}

function findConfigPath() {
  if (process.env.SECRET_GUARD_CONFIG) return expandHome(process.env.SECRET_GUARD_CONFIG);
  const candidates = [
    path.join(os.homedir(), '.dsh', 'secret-guard.config.json'),
    path.join(__dirname, 'secret-guard.config.json'),
  ];
  for (const candidate of candidates) {
    try {
      if (fs.statSync(candidate).isFile()) return candidate;
    } catch {
      /* keep looking */
    }
  }
  return null;
}

function loadConfig() {
  let raw = {};
  const configPath = findConfigPath();
  if (configPath) {
    try {
      raw = JSON.parse(fs.readFileSync(configPath, 'utf8'));
    } catch (error) {
      process.stderr.write(`secret-guard: ignoring invalid config ${configPath}: ${error.message}\n`);
      raw = {};
    }
  }
  const cfg = makeConfig(raw);
  if (process.env.SECRET_GUARD_DISABLE === '1') cfg.disabled = true;
  if (!cfg.logFile && process.env.SECRET_GUARD_LOG) cfg.logFile = process.env.SECRET_GUARD_LOG;
  return cfg;
}

/* ---------------------------------------------------------------------------
 * Secret value detection
 * ------------------------------------------------------------------------- */

const PLACEHOLDER_RE = /^(<.*>|\$\{.*\}|\$[A-Za-z_][A-Za-z0-9_]*|\{\{.*\}\}|%.*%|your[-_].*|example|sample|dummy|placeholder|changeme|change[-_]me|x{3,}|test(ing)?|none|null|true|false|empty|todo|redacted|required|optional|postgres(ql)?|mysql|mariadb|redis|mongo(db)?|root|admin|localhost|allowed|disabled|enabled|default|development|production|staging|local|localdev|override|from_env|env_var|envvar|generated[-_]?password|hardcoded[-_]?for[-_]?test[-_]?only|secure[-_]?password)$/i;

function looksRandom(value) {
  if (value.length < 8) return false;
  if (/^[0-9a-f]{16,}$/i.test(value)) return true;
  const hasDigit = /\d/.test(value);
  const hasUpper = /[A-Z]/.test(value);
  const hasSym = /[^A-Za-z0-9]/.test(value);
  return hasDigit || hasUpper || hasSym;
}

function isPlaceholder(value) {
  if (!value) return true;
  if (/[<>${}]/.test(value)) return true;
  if (/^[A-Z0-9_]+$/.test(value) && value.length > 3) return true; // env var reference
  if (/(generated|hardcoded|placeholder|changeme|change[-_]me|dummy|sample|example)/i.test(value)) return true;
  if (/secret|password|passwd|token/i.test(value)) return true; // words used in placeholders
  if (/(sifre|şifre|buraya|gizli|ornek|örnek|kullanici|veritabani)/i.test(value)) return true;
  return PLACEHOLDER_RE.test(value);
}

const KEY_INCLUDE_RE = /(^|[._-])(password|passwd|pwd|pass|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|credentials?|credential)([._-]|$)|(password|passwd|secret|token|api_?key|access_?key|private_?key|credentials?)$/i;

const KEY_EXCLUDE_RE = /(name|ref|path|file|dir|mount|enabled|disable|class|store|provider|volume|template|type|source|prefix|suffix|length|size|count|ttl|arn|existing|required|optional|header|field|label|annotation|placeholder|regex|pattern|secretref|keyref)/i;

function isSecretKey(key) {
  if (!key) return false;
  if (KEY_EXCLUDE_RE.test(key)) return false;
  return KEY_INCLUDE_RE.test(key);
}

const FIXED_PATTERNS = [
  ['private key', /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/],
  ['AWS access key id', /\b(AKIA|ASIA)[0-9A-Z]{16}\b/],
  ['GitHub token', /\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/],
  ['GitLab token', /\bglpat-[A-Za-z0-9_-]{20,}\b/],
  ['Slack token', /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/],
  ['Stripe key', /\b[rs]k_(live|test)_[A-Za-z0-9]{16,}\b/],
  ['OpenAI/Anthropic key', /\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b/],
  ['Google API key', /\bAIza[0-9A-Za-z_-]{30,}\b/],
  ['HuggingFace token', /\bhf_[A-Za-z0-9]{20,}\b/],
  ['npm token', /\bnpm_[A-Za-z0-9]{30,}\b/],
  ['PyPI token', /\bpypi-[A-Za-z0-9_-]{30,}\b/],
  ['SendGrid key', /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/],
  ['Twilio API key', /\bSK[0-9a-fA-F]{32}\b/],
  ['DigitalOcean token', /\bdop_v1_[a-f0-9]{64}\b/],
  ['Discord webhook', /https?:\/\/discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_-]+/],
  ['JWT', /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/],
  ['Bearer token', /Authorization\s*:\s*Bearer\s+[A-Za-z0-9._\-]{16,}/i],
  ['Basic auth header', /Authorization\s*:\s*Basic\s+[A-Za-z0-9+/=]{12,}/i],
];

function hasUrlCredential(line) {
  const m = /:\/\/[^/\s:@]{1,64}:([^@\s/]{4,})@/.exec(line);
  if (!m) return false;
  const pw = m[1];
  if (/[${}<>%'"`+()]/.test(pw)) return false;
  return looksRandom(pw) && !isPlaceholder(pw);
}

function lineAllowed(line, cfg) {
  for (const re of cfg._allowLines || []) {
    if (re.test(line)) return true;
  }
  return false;
}

/** Detect a secret on a single line. Returns a type label or null; never the value. */
function findSecretInLine(rawLine, cfg) {
  if (typeof rawLine !== 'string') return null;
  const line = rawLine.trim();
  if (!line) return null;
  if (line.startsWith('//') || line.startsWith('*') || line.startsWith('/*')) return null;
  if (line.startsWith('#')) return null;
  if (lineAllowed(line, cfg)) return null;

  for (const [name, re] of FIXED_PATTERNS) {
    if (re.test(line)) return name;
  }
  if (hasUrlCredential(line)) return 'credential in URL';

  for (const re of cfg._extraSecret || []) {
    if (re.test(line)) return 'custom secret pattern';
  }

  // Strict "KEY: value" / "KEY=value" assignment (optional quotes, trailing comma/comment).
  const m = /^(?:export\s+)?(["']?)([A-Za-z_][A-Za-z0-9_.-]{0,64})\1\s*[:=]\s*(["']?)([^\n]+?)\3\s*,?\s*(?:#.*)?$/.exec(line);
  if (m) {
    const key = m[2];
    const value = m[4].trim();
    if (key.includes('.') || key.includes('[')) return null;
    if (!isSecretKey(key)) return null;
    if (/[\s&|?(){}<>]/.test(value)) return null;
    if (/^\/[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*$/.test(value)) return null; // SSM-style path
    if (/^\.{1,2}\//.test(value)) return null; // relative file path
    if (/^(process\.env|env|os\.environ|getenv|import\.meta)/i.test(value)) return null; // code expression
    if (/^[A-Za-z_$][A-Za-z0-9_$]*(\.[A-Za-z_$][A-Za-z0-9_$]*)+$/.test(value)) return null; // property access
    if (isPlaceholder(value)) return null;
    if (!looksRandom(value)) return null;
    return `secret assignment (${key.replace(/[^A-Za-z0-9_.-]/g, '')})`;
  }

  // Hardcoded fallback literals: process.env.X || "literal" / ?? 'literal'
  const fallback = /(?:\|\||\?\?)\s*["']([A-Za-z0-9+/=._-]{16,})["']/.exec(line);
  if (fallback && looksRandom(fallback[1]) && !isPlaceholder(fallback[1])) return 'hardcoded fallback secret';

  return null;
}

/** Find all secret-like lines. Returns [{ line, type }] — values are never included. */
function findSecretsInText(text, cfg = makeConfig()) {
  const hits = [];
  if (typeof text !== 'string' || text === '') return hits;
  const lines = text.split(/\r?\n/);
  let pendingName = null;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const hit = findSecretInLine(line, cfg);
    if (hit) {
      hits.push({ line: i + 1, type: hit });
      pendingName = null;
      continue;
    }
    // YAML env pair: "- name: DB_PASSWORD" followed by "value: <literal>"
    const nm = /^\s*-?\s*name:\s*["']?([A-Za-z0-9_.-]+)["']?\s*$/.exec(line);
    if (nm && isSecretKey(nm[1])) {
      pendingName = nm[1];
      continue;
    }
    if (pendingName) {
      const vm = /^\s*value:\s*["']?([^\s"']{6,})["']?\s*$/.exec(line);
      const v = vm ? vm[1] : null;
      const pathLike = v && (/^\/[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*$/.test(v) || /^\.{1,2}\//.test(v));
      if (v && !pathLike && !isPlaceholder(v) && looksRandom(v)) {
        hits.push({ line: i + 1, type: `secret env value (${pendingName})` });
      }
      if (line.trim() && !line.trim().startsWith('#')) pendingName = null;
    }
  }
  return hits;
}

/** Return the first secret type found in text, or null. */
function findSecret(text, cfg = makeConfig()) {
  const hits = findSecretsInText(text, cfg);
  return hits.length ? hits[0].type : null;
}

/* ---------------------------------------------------------------------------
 * Path policy
 * ------------------------------------------------------------------------- */

const TEMPLATE_ENV_RE = /\.(example|sample|template|dist|tpl)$/i;

const SECRET_BASENAMES = new Set([
  'cookies.txt', '.netrc', '.pgpass', '.npmrc', 'id_rsa', 'id_ed25519',
  'credentials', 'credentials.json', 'credentials.txt', '.credentials.yaml',
  'secret.txt', 'kubeconfig', '.htpasswd', '.dockerconfigjson',
]);

function resolvePath(p, cwd) {
  let raw = String(p).trim().replace(/^["']|["']$/g, '');
  if (!raw) return '';
  raw = expandHome(raw);
  if (!path.isAbsolute(raw)) raw = path.resolve(cwd || process.cwd(), raw);
  return raw.replace(/\\/g, '/');
}

/** Whether a path points at a secret-bearing file (values must not be read). */
function isSecretPath(p, cwd = process.cwd(), cfg = makeConfig()) {
  if (!p || typeof p !== 'string') return false;
  const norm = resolvePath(p, cwd);
  if (!norm) return false;

  for (const re of cfg._allowPaths || []) {
    if (re.test(norm) || re.test(p)) return false;
  }

  const base = path.basename(norm).toLowerCase();
  const lower = norm.toLowerCase();

  if (TEMPLATE_ENV_RE.test(base)) return false;

  // .env and variants
  if (/^\.env(\.|$)/.test(base) || /\.env$/.test(base)) return true;
  if (base === '.envrc') return true;

  // well-known file names
  if (SECRET_BASENAMES.has(base)) return true;
  if (/^id_(rsa|dsa|ecdsa|ed25519)(\.|$)/.test(base) && !base.endsWith('.pub')) return true;
  if (/^(credential|credentials)/.test(base)) return true;
  if (/\.(pem|key|p12|pfx|jks|keystore|ppk|ovpn|kubeconfig)$/.test(base)) return true;
  if (/^secret(s)?\.(txt|env|json|yaml|yml)$/.test(base) && !norm.includes('/templates/')) return true;
  if (/^secrets?[-_]/.test(base) && /\.(txt|env|json|yaml|yml)$/.test(base) && !norm.includes('/templates/')) return true;

  // location-based rules
  if (/\/\.ssh\/id_[^/]+$/.test(lower) && !lower.endsWith('.pub')) return true;
  if (/\/\.kube\/config$/.test(lower)) return true;
  if (/\/\.aws\/credentials$/.test(lower)) return true;
  if (/\/\.docker\/config\.json$/.test(lower)) return true;
  if (/\/\.dsh\/\.credentials\.yaml$/.test(lower)) return true;
  if (/\.tfstate(\.backup)?$/.test(lower)) return true;
  if (/\/\.secrets?(\/|$)/.test(lower)) return true;
  if (/\/secrets?\/[^/]+$/.test(lower) && !/\/templates\//.test(lower) && !/^(readme|license|changelog)(\.[a-z0-9]+)?$/i.test(base)) return true;

  for (const re of cfg._denyPaths || []) {
    if (re.test(norm)) return true;
  }
  return false;
}

/* ---------------------------------------------------------------------------
 * Shell command policy
 * ------------------------------------------------------------------------- */

const BASH_SECRET_PATTERNS = [
  [/\b(printenv|env)\s*($|[;&|])/, 'env dump'],
  [/\bkubectl\b[^\n;&|]*\b(get|describe|edit)\b[^\n;&|]*\bsecrets?\b/i, 'kubectl secret read'],
  [/\bkubectl\b[^\n;&|]*\bsecrets?\b[^\n;&|]*(-o|--output)[^\n;&|]*(yaml|json)/i, 'kubectl secret yaml/json'],
  [/\bkubectl\b[^\n;&|]*\bconfig\s+view\b/i, 'kubeconfig view'],
  [/\bkubectl\b[^\n;&|]*\bexec\b[^\n;&|]*\b(env|printenv)\b/i, 'kubectl exec env'],
  [/\baws\b[^\n;&|]*\bssm\b[^\n;&|]*\bget-parameters?(?:-by-path)?\b[^\n;&|]*--with-decryption/i, 'SSM decrypt'],
  [/\baws\b[^\n;&|]*\bsecretsmanager\b[^\n;&|]*\b(get-secret-value|get-random-password)\b/i, 'Secrets Manager read'],
  [/\baws\b[^\n;&|]*\becr\b[^\n;&|]*\bget-login-password\b/i, 'ECR login token'],
  [/\baws\b[^\n;&|]*\b(configure\s+(?:get|export-credentials)|sts\s+(?:get-session-token|assume-role)|kms\s+decrypt)\b/i, 'AWS credential command'],
  [/\bhelm\b[^\n;&|]*\bget\s+(?:all|values|manifest|hooks|metadata)\b/i, 'helm secret render'],
  [/\bhelm\b[^\n;&|]*\btemplate\b/i, 'helm template'],
  [/\bgit\s+(show|log\s+-p|diff)\b[^\n;&|]*(\.env|secret|credential)/i, 'git secret history'],
];

function firstToken(cmd) {
  const token = String(cmd).trim().split(/\s+/)[0] || '';
  return path.basename(token);
}

/** Check a shell command for secret access. Returns a label or null. */
function checkBashCommand(cmd, cfg = makeConfig()) {
  if (typeof cmd !== 'string' || !cmd) return null;
  for (const [re, label] of BASH_SECRET_PATTERNS) {
    if (re.test(cmd)) return label;
  }
  for (const re of cfg._deniedCommands || []) {
    if (re.test(cmd)) return 'custom denied command';
  }
  for (const token of cmd.split(/[\s'"`;|&()<>]+/)) {
    if (!token || (!token.includes('/') && !token.startsWith('~'))) continue;
    if (isSecretPath(token, process.cwd(), cfg)) return `secret file access (${path.basename(token)})`;
  }
  return null;
}

/* ---------------------------------------------------------------------------
 * Hook checks
 * ------------------------------------------------------------------------- */

const PATH_KEYS = ['file_path', 'filePath', 'path', 'file', 'filename', 'target'];
const SHELL_TOOLS = new Set(['bash', 'shell', 'terminal', 'pwsh', 'run_command']);
const PATCH_FILE_RE = /^\*\*\* (?:Add|Update|Delete) File: (.+)$/;

/** PreToolUse: returns { reason, target } for a denial, or null to allow. */
function preCheck(payload, cfg = makeConfig()) {
  const tool = String(payload?.tool_name || '');
  const args = isObject(payload?.tool_input) ? payload.tool_input : {};
  const cwd = typeof payload?.cwd === 'string' ? payload.cwd : process.cwd();

  // Secret path arguments on any tool.
  for (const key of PATH_KEYS) {
    const value = args[key];
    if (typeof value === 'string' && value && isSecretPath(value, cwd, cfg)) {
      const base = path.basename(resolvePath(value, cwd));
      return { reason: `Secret file access blocked: ${base}`, target: base };
    }
  }

  // Patch payloads: inspect target file headers.
  for (const key of ['patch', 'input', 'diff']) {
    const text = args[key];
    if (typeof text !== 'string' || !text) continue;
    for (const line of text.split(/\r?\n/)) {
      const m = PATCH_FILE_RE.exec(line);
      if (m && isSecretPath(m[1], cwd, cfg)) {
        const base = path.basename(resolvePath(m[1], cwd));
        return { reason: `Secret file access blocked: ${base}`, target: base };
      }
    }
  }

  // Shell commands.
  if (SHELL_TOOLS.has(tool)) {
    const cmd = String(args.command ?? args.cmd ?? '');
    const hit = checkBashCommand(cmd, cfg);
    if (hit) {
      return { reason: `Blocked by secret-guard: ${hit}`, target: firstToken(cmd) || tool };
    }
  }

  return null;
}

/** PostToolUse: returns { reason, target } when the output looks like it carries a secret. */
function postCheck(payload, cfg = makeConfig()) {
  const tool = String(payload?.tool_name || '');
  const response = payload?.tool_response;
  let text = '';
  if (typeof response === 'string') {
    text = response;
  } else if (response !== undefined && response !== null) {
    try {
      text = JSON.stringify(response);
    } catch {
      text = '';
    }
  }
  if (!text) return null;

  const type = findSecret(text, cfg);
  if (!type) return null;
  return {
    reason:
      `Blocked by secret-guard: tool output appears to contain a secret (${type}). ` +
      'The output was withheld from the model. Do not retry through another route; ' +
      'ask the user, or use only a reference name (SSM parameter path, Kubernetes secret name, env var).',
    target: tool || 'tool',
  };
}

/* ---------------------------------------------------------------------------
 * Hook I/O
 * ------------------------------------------------------------------------- */

function emitPreDeny(reason) {
  process.stdout.write(JSON.stringify({
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      permissionDecision: 'deny',
      permissionDecisionReason: reason,
    },
  }));
}

function emitPostBlock(reason) {
  process.stdout.write(JSON.stringify({
    decision: 'block',
    reason,
    hookSpecificOutput: {
      hookEventName: 'PostToolUse',
      permissionDecision: 'deny',
      permissionDecisionReason: reason,
    },
  }));
}

/** Append metadata-only audit records (never values). */
function audit(cfg, entry) {
  const file = cfg.logFile;
  if (!file) return;
  try {
    fs.appendFileSync(expandHome(file), JSON.stringify({ ts: new Date().toISOString(), ...entry }) + '\n');
  } catch {
    /* logging must never break the guard or the agent */
  }
}

function readPayload() {
  if (process.stdin.isTTY) return {};
  try {
    const raw = fs.readFileSync(0, 'utf8');
    return raw ? JSON.parse(raw) : {};
  } catch {
    return {};
  }
}

function runHook(mode) {
  const cfg = loadConfig();
  if (cfg.disabled) return;
  const payload = readPayload();
  if (mode === 'pre' && cfg.preToolUse) {
    const res = preCheck(payload, cfg);
    if (res) {
      emitPreDeny(res.reason);
      audit(cfg, { mode: 'pre', tool: String(payload.tool_name || ''), reason: res.reason, target: res.target });
    }
  } else if (mode === 'post' && cfg.postToolUse) {
    const res = postCheck(payload, cfg);
    if (res) {
      emitPostBlock(res.reason);
      audit(cfg, { mode: 'post', tool: String(payload.tool_name || ''), reason: res.reason, target: res.target });
    }
  }
}

/* ---------------------------------------------------------------------------
 * CLI
 * ------------------------------------------------------------------------- */

const HELP = `secret-guard ${VERSION} — hook-based secret protection for coding agents

USAGE
  secret-guard.js pre                 PreToolUse hook (JSON payload on stdin)
  secret-guard.js post                PostToolUse hook (JSON payload on stdin)
  secret-guard.js check <path>...     Scan files/directories; prints path:line: type
  secret-guard.js --version
  secret-guard.js --help

ENVIRONMENT
  SECRET_GUARD_CONFIG=<file>    JSON config (default: ~/.dsh/secret-guard.config.json)
  SECRET_GUARD_LOG=<file>       Append metadata-only JSONL audit records on denials
  SECRET_GUARD_DISABLE=1        Disable all checks (hooks become no-ops)

EXIT CODES (check)
  0  no secrets found
  1  secrets found
  2  usage error
`;

const SKIP_DIRS = new Set(['.git', 'node_modules', 'vendor', '.venv', 'dist', 'build', '.next', 'coverage']);

function collectFiles(target, out) {
  let stat;
  try {
    stat = fs.statSync(target);
  } catch {
    return;
  }
  if (stat.isFile()) {
    out.push(target);
    return;
  }
  if (!stat.isDirectory()) return;
  let entries;
  try {
    entries = fs.readdirSync(target, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    if (entry.isSymbolicLink()) continue;
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue;
      collectFiles(path.join(target, entry.name), out);
    } else if (entry.isFile()) {
      out.push(path.join(target, entry.name));
    }
  }
}

function cmdCheck(targets) {
  if (targets.length === 0) {
    process.stderr.write('usage: secret-guard.js check <file|dir>...\n');
    return 2;
  }
  const cfg = loadConfig();
  const files = [];
  for (const target of targets) collectFiles(target, files);

  let found = 0;
  for (const file of files) {
    let text;
    try {
      const stat = fs.statSync(file);
      if (stat.size > 2 * 1024 * 1024) continue; // skip very large files
      text = fs.readFileSync(file, 'utf8');
    } catch {
      continue;
    }
    for (const hit of findSecretsInText(text, cfg)) {
      process.stdout.write(`${file}:${hit.line}: ${hit.type}\n`);
      found++;
    }
  }
  process.stderr.write(`secret-guard: scanned ${files.length} file(s), ${found} finding(s)\n`);
  return found > 0 ? 1 : 0;
}

function main(argv) {
  const command = argv[0] || '';
  switch (command) {
    case 'pre':
    case 'post':
      runHook(command);
      return 0;
    case 'check':
      return cmdCheck(argv.slice(1));
    case '--version':
    case '-v':
    case 'version':
      process.stdout.write(`${VERSION}\n`);
      return 0;
    case '--help':
    case '-h':
    case 'help':
    case '':
      process.stdout.write(HELP);
      return command === '' ? 2 : 0;
    default:
      process.stderr.write(`secret-guard: unknown command "${command}"\n\n${HELP}`);
      return 2;
  }
}

module.exports = {
  VERSION,
  DEFAULT_CONFIG,
  makeConfig,
  loadConfig,
  findSecret,
  findSecretsInText,
  findSecretInLine,
  isSecretPath,
  checkBashCommand,
  preCheck,
  postCheck,
};

if (require.main === module) {
  process.exitCode = main(process.argv.slice(2));
}
