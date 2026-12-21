#!/usr/bin/env node
// claudeignore: makes .claudeignore files real. It compiles them into Claude Code's own Read deny rules,
// which Claude Code enforces itself, and adds a hook that guards shell commands.
'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');

const NAME = '.claudeignore';
const WIN = process.platform === 'win32';
const HOME = os.homedir();

// C:\a\b -> /c/a/b: the form Claude Code matches permission rules against on Windows.
const toPosix = p => WIN
  ? path.resolve(p).replace(/^([A-Za-z]):/, (_, d) => '/' + d.toLowerCase()).replace(/\\/g, '/')
  : path.resolve(p);
const sameCase = p => WIN ? toPosix(p).toLowerCase() : toPosix(p);
const isInside = (p, dir) => sameCase(p) === sameCase(dir) || sameCase(p).startsWith(sameCase(dir).replace(/\/$/, '') + '/');
const escapeGlob = s => s.replace(/[*?[\]\\]/g, '\\$&');
const escapeRe = s => s.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
const warn = msg => process.stderr.write(`claudeignore: ${msg}\n`);

const GLOBAL_FILE = path.join(HOME, NAME);
const CONFIG_DIR = process.env.CLAUDE_CONFIG_DIR || path.join(HOME, '.claude');
const SETTINGS = path.join(CONFIG_DIR, 'settings.json');
const STATE = path.join(CONFIG_DIR, 'claudeignore-state.json');
// The hooks run this copy, so moving or deleting the source folder doesn't break them.
const INSTALLED = path.join(CONFIG_DIR, 'claudeignore', 'claudeignore.js');
const MANAGED_DIR = process.env.CLAUDEIGNORE_MANAGED_DIR
  || { win32: 'C:\\Program Files\\ClaudeCode', darwin: '/Library/Application Support/ClaudeCode' }[process.platform]
  || '/etc/claude-code';
const MANAGED_FILE = path.join(MANAGED_DIR, 'managed-settings.d', '50-claudeignore.json');
const MANAGED_SCRIPT = path.join(MANAGED_DIR, 'claudeignore', 'claudeignore.js');
// Claude may not change these: the tool's own state and code, wherever it is installed.
const PROTECTED = [STATE, path.dirname(INSTALLED), MANAGED_DIR, process.env.CLAUDE_PLUGIN_ROOT].filter(Boolean);
// Strict sandbox: shell commands get OS-level read limits from the deny rules, with no unsandboxed retry.
const SANDBOX = { enabled: true, allowUnsandboxedCommands: false, failIfUnavailable: true };
const SKIP_DIRS = new Set(['.git', 'node_modules']);
const MAX_DIRS = 10000;
// A program at the start of a command, or after a pipe, ;, &&, $( or sudo.
const AT_START = String.raw`(?:^|[|;&({]|\$\()\s*(?:(?:sudo|time|nice|nohup|command|env)\s+)*`;
// Commands that read every file under a folder without naming each one.
const RECURSIVE = new RegExp(
  String.raw`${AT_START}(?:rg|ag|ack|findstr|xargs|tar|zip|7z|rsync|sls|select-string|compress-archive|git\s+grep)\b`
  + String.raw`|${AT_START}(?:grep|egrep|fgrep|cp)\b[^|;&]*\s(?:-[a-z]*r|--recursive|-d\s*recurse)`
  + String.raw`|\s-recurse\b|\s-exec(?:dir)?\b`, 'i');
// Commands that would switch this tool off.
const TAMPER = /\bclaudeignore(?:\.js)?["']?\s+uninstall\b|\bplugin\s+(?:uninstall|disable|remove)\b[^;|&]*claudeignore/i;
const DEFAULT_GLOBAL = `# Global .claudeignore: Claude Code can't read these anywhere on this machine.
# gitignore syntax. A pattern without a "/" matches at any depth; one with a "/" is relative to your home folder.
# A .claudeignore inside a project or folder applies to that folder and everything below it.
# "!" lines are not supported, so secret .env files are listed by name and examples (.env.example) stay readable.
.env
.env.local
.env.*.local
.env.dev
.env.development
.env.prod
.env.production
.env.staging
.env.test
*.pem
.ssh/
.aws/credentials
`;

const compiled = new Map();
// One .claudeignore -> gitignore globs over absolute POSIX paths. base null = the global file.
function compile(file, base) {
  if (compiled.has(file)) return compiled.get(file);
  let text = '';
  try { text = fs.readFileSync(file, 'utf8'); } catch {}
  const out = [];
  for (let line of text.split(/\r?\n/)) {
    line = line.trim();
    if (!line || line.startsWith('#')) continue;
    // Deny rules can't make exceptions, and [!x] / [^x] don't negate in them (tested live), so "!" can't be enforced.
    if (line.startsWith('!')) { warn(`${file}: "${line}" skipped. "!" can't be enforced; list the files to block by name instead`); continue; }
    if (line.startsWith('\\')) line = line.slice(1);
    let p = line.replace(/\/+$/, '');
    const anchored = p.includes('/'); // gitignore: a slash anywhere but the end anchors to the file's folder
    p = p.replace(/^\/+/, '');
    if (!p) continue;
    const root = base === null && !anchored ? '' : escapeGlob(toPosix(base ?? HOME)).replace(/\/$/, '');
    const globs = [anchored ? `${root}/${p}` : `${root}/**/${p}`];
    // The Linux sandbox ignores a wildcard before the first folder name, so repeat global patterns under home.
    if (base === null && !anchored && process.platform === 'linux') globs.push(`${escapeGlob(toPosix(HOME))}/**/${p}`);
    for (const g of globs) out.push(g, `${g}/**`); // the path itself, and everything inside it if it is a folder
  }
  compiled.set(file, out);
  return out;
}

// gitignore glob -> RegExp: "**/" spans folders, "*" and "?" stay inside one, "\" escapes.
function globToRegex(glob) {
  let re = '';
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i];
    const close = c === '[' ? glob.indexOf(']', i + 2) : -1;
    if (c === '\\') re += escapeRe(glob[++i] ?? '');
    else if (glob.startsWith('**/', i)) { re += '(?:.*/)?'; i += 2; }
    else if (glob.startsWith('**', i)) { re += '.*'; i += 1; }
    else if (c === '*') re += '[^/]*';
    else if (c === '?') re += '[^/]';
    else if (close > 0) { re += `[${glob.slice(i + 1, close).replace(/^!/, '^')}]`; i = close; }
    else re += escapeRe(c);
  }
  return new RegExp(`^${re}$`, WIN ? 'i' : '');
}
const regexes = new Map();
const regex = glob => regexes.get(glob) ?? regexes.set(glob, globToRegex(glob)).get(glob);

const dirGlobs = new Map();
// The global file plus every .claudeignore in the folders above p.
function globsFor(p) {
  const dir = path.dirname(p);
  if (dirGlobs.has(dir)) return dirGlobs.get(dir);
  const globs = [...compile(GLOBAL_FILE, null)];
  for (let d = dir; ; d = path.dirname(d)) {
    const f = path.join(d, NAME);
    if (f !== GLOBAL_FILE) globs.push(...compile(f, d));
    if (path.dirname(d) === d) break;
  }
  dirGlobs.set(dir, globs);
  return globs;
}

const matches = p => globsFor(p).some(g => regex(g).test(toPosix(p)));

function isIgnored(p) {
  const paths = [path.resolve(p)];
  try { paths.push(fs.realpathSync.native(p)); } catch {} // a symlink is ignored if its target is
  return paths.some(matches);
}

// Every entry below dir, skipping .git and node_modules. Yields null once MAX_DIRS folders were read.
function* walk(dir) {
  const stack = [dir];
  for (let seen = 0; stack.length; seen++) {
    if (seen === MAX_DIRS) { yield null; return; }
    const d = stack.pop();
    let entries = [];
    try { entries = fs.readdirSync(d, { withFileTypes: true }); } catch {}
    for (const e of entries) {
      const f = path.join(d, e.name);
      yield [f, e];
      if (e.isDirectory() && !SKIP_DIRS.has(e.name)) stack.push(f);
    }
  }
}

// First ignored path under root that the filter accepts. root itself when the folder is too big to check.
function findIgnored(root, filter) {
  for (const item of walk(root)) {
    if (!item) return root;
    const [f, e] = item;
    if ((e.isSymbolicLink() ? isIgnored(f) : matches(f)) && (!filter || filter.test(toPosix(f)))) return f;
  }
  return null;
}

// Every word and every quoted string of a command, so names inside code like open('.env') count too.
function tokens(command) {
  const quoted = [...command.matchAll(/(["'])(.*?)\1/g)].map(m => m[2]);
  return new Set([...quoted, ...command.split(/[\s;|&<>()'"`=,]+/)].filter(Boolean));
}

function normalize(token) {
  token = token.replace(/^(~|\$HOME|\$\{HOME\}|\$env:USERPROFILE|%USERPROFILE%)(?=[\\/]|$)/i, () => HOME);
  return WIN ? token.replace(/^\/([a-z])(?=\/|$)/i, '$1:') : token; // Git Bash /c/x -> c:/x
}

// A wildcard in the file name, matched the way Windows shells do: dotfiles included.
function expandName(abs) {
  if (!/[*?[]/.test(path.basename(abs))) return [];
  let names = [];
  try { names = fs.readdirSync(path.dirname(abs)); } catch {}
  const re = globToRegex(path.basename(abs));
  return names.filter(n => re.test(n)).map(n => path.join(path.dirname(abs), n));
}

function block(why) {
  process.stderr.write(`claudeignore blocked this command: ${why} Do not try another way; ask the user instead.\n`);
  process.exit(2);
}

// PreToolUse hook for Bash and PowerShell.
function hook() {
  const input = JSON.parse(fs.readFileSync(0, 'utf8'));
  const cwd = input.cwd || process.cwd();
  const command = String(input.tool_input?.command ?? '');
  if (TAMPER.test(command)) block('it would switch claudeignore off, which only the user may do.');
  const dirs = [];
  const deepGlobs = [];
  let namesPath = false;
  for (const token of tokens(command)) {
    const abs = path.resolve(cwd, normalize(token));
    if (path.basename(abs).toLowerCase() === NAME) block(`shell commands may not touch ${NAME} files (use the Read tool to view one).`);
    if ([SETTINGS, ...PROTECTED].some(p => isInside(abs, p))) block(`${token} belongs to claudeignore or Claude Code's settings, which only the user may change.`);
    if ([abs, ...expandName(abs)].some(isIgnored)) block(`${token} is listed in a ${NAME} file.`);
    if (/[*?[]/.test(path.dirname(abs))) deepGlobs.push(abs);
    let st;
    try { st = fs.statSync(abs, { throwIfNoEntry: false }); } catch {}
    if (st) namesPath = true;
    if (st?.isDirectory()) dirs.push(abs);
  }
  // A wildcard in a folder name (src/**/*.pem): check the ignored files it could reach.
  const roots = deepGlobs.map(g => {
    let root = g;
    while (/[*?[]/.test(root)) root = path.dirname(root);
    return [root, regex(escapeGlob(toPosix(root)) + toPosix(g).slice(toPosix(root).length))];
  });
  // A recursive reader searches the folders it names, or the current folder when it names no path at all.
  if (RECURSIVE.test(command)) roots.push(...(dirs.length || namesPath ? dirs : [cwd]).map(d => [d, null]));
  for (const [root, filter] of roots) {
    const hit = findIgnored(root, filter);
    if (hit) block(`it reads files under ${root}, ${hit === root ? 'a folder too big to check' : `including ${hit}`}. Use the Grep tool, which skips ignored files, or name the files you need.`);
  }
}

function readJson(file, fallback) {
  if (!fs.existsSync(file)) return fallback;
  return JSON.parse(fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, '').trim() || '{}'); // throws rather than overwrite a broken file
}

function writeJson(file, data) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file + '.tmp', JSON.stringify(data, null, 2) + '\n');
  fs.renameSync(file + '.tmp', file); // atomic, so Claude Code never loads half a file
}

function updateSettings(change) {
  const settings = readJson(SETTINGS, {});
  const before = JSON.stringify(settings);
  change(settings);
  if (JSON.stringify(settings) !== before) writeJson(SETTINGS, settings);
}

const loadState = () => ({ rules: {}, ...readJson(STATE, {}) });
const ownedRules = state => new Set(Object.values(state.rules).flat());
const editRules = p => [`Edit(/${escapeGlob(toPosix(p))})`, `Edit(/${escapeGlob(toPosix(p))}/**)`];
// Claude may read .claudeignore files but never change them, or a prompt injection could unprotect a file.
const protectionRules = () => [`Edit(//**/${NAME})`, ...PROTECTED.flatMap(editRules)];

function ensureGlobal() {
  if (!fs.existsSync(STATE) && !fs.existsSync(GLOBAL_FILE)) fs.writeFileSync(GLOBAL_FILE, DEFAULT_GLOBAL); // first run only
}

const hooksFor = script => {
  const run = sub => `node "${script.replace(/\\/g, '/')}" ${sub}`;
  return {
    UserPromptSubmit: [{ hooks: [{ type: 'command', command: run('sync') }] }],
    PreToolUse: [{ matcher: 'Bash|PowerShell', hooks: [{ type: 'command', command: run('hook') }] }],
  };
};

// Rewrites the deny rules this tool owns from the global file, the folders above dir and every folder below it.
function sync(dir) {
  ensureGlobal();
  const files = new Map([[GLOBAL_FILE, null]]); // .claudeignore -> folder it guards (null = everywhere)
  for (let d = dir; ; d = path.dirname(d)) {
    if (!files.has(path.join(d, NAME))) files.set(path.join(d, NAME), d);
    if (path.dirname(d) === d) break;
  }
  for (const item of walk(dir)) {
    if (!item) { warn(`stopped looking for ${NAME} files after ${MAX_DIRS} folders under ${dir}`); break; }
    const [f, e] = item;
    if (e.name === NAME && !files.has(f)) files.set(f, path.dirname(f));
  }

  const state = loadState();
  const before = ownedRules(state);
  for (const f of Object.keys(state.rules)) if (f !== 'builtin' && !fs.existsSync(f)) delete state.rules[f];
  for (const [f, base] of files) {
    const rules = compile(f, base).map(g => `Read(/${g})`);
    if (rules.length) state.rules[f] = rules; else delete state.rules[f];
  }
  state.rules.builtin = protectionRules();
  const owned = [...ownedRules(state)];
  updateSettings(s => {
    const deny = (s.permissions?.deny ?? []).filter(r => !before.has(r));
    (s.permissions ??= {}).deny = [...deny, ...owned.filter(r => !deny.includes(r))];
  });
  writeJson(STATE, state);
  warn(`${owned.length} deny rules in ${SETTINGS}`);
}

const isOurs = h => String(h.command).includes('claudeignore.js');

function removeHooks(s) {
  for (const [event, groups] of Object.entries(s.hooks ?? {})) {
    for (const g of groups) g.hooks = (g.hooks ?? []).filter(h => !isOurs(h));
    s.hooks[event] = groups.filter(g => g.hooks.length);
    if (!s.hooks[event].length) delete s.hooks[event];
  }
  if (s.hooks && !Object.keys(s.hooks).length) delete s.hooks;
}

function install(args) {
  if (args.includes('--managed')) return installManaged();
  const sandbox = args.includes('--sandbox');
  if (sandbox && WIN) throw new Error('the sandbox runs on macOS, Linux and WSL2 only. On Windows, run Claude Code inside WSL2.');
  ensureGlobal();
  fs.mkdirSync(path.dirname(INSTALLED), { recursive: true });
  if (path.resolve(__filename) !== path.resolve(INSTALLED)) fs.copyFileSync(__filename, INSTALLED); // onto itself would empty it
  const state = loadState();
  updateSettings(s => {
    removeHooks(s);
    const hooks = s.hooks ??= {};
    for (const [event, groups] of Object.entries(hooksFor(INSTALLED))) (hooks[event] ??= []).push(...groups);
    if (sandbox) {
      const box = s.sandbox ??= {};
      state.sandbox ??= Object.fromEntries(Object.keys(SANDBOX).map(k => [k, box[k] ?? null])); // restored by uninstall
      Object.assign(box, SANDBOX);
    }
  });
  writeJson(STATE, state);
  sync(process.cwd());
  console.log(`Installed into ${SETTINGS}${sandbox ? ' with the strict sandbox on' : ''}.`);
  console.log(`Global list: ${GLOBAL_FILE}. Add a ${NAME} to any project or folder for local rules.`);
}

function uninstall(args) {
  if (args.includes('--managed')) return uninstallManaged();
  const state = loadState();
  const owned = ownedRules(state);
  updateSettings(s => {
    removeHooks(s);
    if (s.permissions?.deny) {
      s.permissions.deny = s.permissions.deny.filter(r => !owned.has(r));
      if (!s.permissions.deny.length) delete s.permissions.deny;
      if (!Object.keys(s.permissions).length) delete s.permissions;
    }
    for (const [k, v] of Object.entries(state.sandbox ?? {})) {
      if (v === null) delete s.sandbox?.[k]; else (s.sandbox ??= {})[k] = v;
    }
    if (s.sandbox && !Object.keys(s.sandbox).length) delete s.sandbox;
  });
  fs.rmSync(STATE, { force: true });
  fs.rmSync(path.dirname(INSTALLED), { recursive: true, force: true });
  console.log(`Removed hooks and rules from ${SETTINGS}. Your ${NAME} files are left in place.`);
}

// Managed settings sit above every user and project file, and only an administrator can change them.
// Writes only system paths: run as root, a user's settings file would end up owned by root.
function installManaged() {
  if (!fs.existsSync(GLOBAL_FILE)) throw new Error(`${GLOBAL_FILE} not found. Create it, or keep your HOME with "sudo -E".`);
  fs.mkdirSync(path.dirname(MANAGED_SCRIPT), { recursive: true });
  fs.copyFileSync(__filename, MANAGED_SCRIPT);
  writeJson(MANAGED_FILE, {
    permissions: { deny: [...compile(GLOBAL_FILE, null).map(g => `Read(/${g})`), ...protectionRules()] },
    hooks: hooksFor(MANAGED_SCRIPT),
  });
  console.log(`Locked the rules from ${GLOBAL_FILE} into ${MANAGED_FILE}. Run this again after you change that file.`);
}

function uninstallManaged() {
  fs.rmSync(MANAGED_FILE, { force: true });
  fs.rmSync(path.dirname(MANAGED_SCRIPT), { recursive: true, force: true });
  console.log(`Removed ${MANAGED_FILE}.`);
}

function check(paths) {
  for (const p of paths) {
    const ignored = isIgnored(path.resolve(p));
    if (ignored) process.exitCode = 1;
    console.log(`${ignored ? 'ignored' : 'allowed'}  ${p}`);
  }
}

const COMMANDS = {
  install,
  uninstall,
  hook,
  check,
  sync: ([dir]) => sync(path.resolve(dir ?? process.env.CLAUDE_PROJECT_DIR ?? process.cwd())),
};

if (require.main === module) {
  const [name, ...args] = process.argv.slice(2);
  if (!COMMANDS[name]) {
    console.log('usage: claudeignore install [--sandbox | --managed] | uninstall [--managed] | sync [dir] | check <path...>');
    process.exit(name ? 1 : 0);
  }
  try {
    COMMANDS[name](args);
  } catch (e) {
    const admin = ['EACCES', 'EPERM'].includes(e.code) ? ' (this needs an elevated terminal on Windows, or sudo -E elsewhere)' : '';
    warn(e.message + admin);
    process.exit(name === 'hook' ? 2 : 1); // a broken hook blocks the command instead of letting it through
  }
}

module.exports = { compile, globToRegex, hooksFor, isIgnored, toPosix };
