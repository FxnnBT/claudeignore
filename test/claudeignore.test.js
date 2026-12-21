const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

// A fake home and managed folder, set before the module loads, so nothing touches the real ~/.claude.
// Not under os.tmpdir(): on Windows that sits inside the real home, whose .claudeignore would then apply.
const tmp = fs.realpathSync(fs.mkdtempSync(path.join(__dirname, 'tmp-')));
test.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
const home = path.join(tmp, 'home');
const proj = path.join(tmp, 'proj');
const managed = path.join(tmp, 'managed');
process.env.HOME = process.env.USERPROFILE = home;
process.env.CLAUDEIGNORE_MANAGED_DIR = managed;
for (const v of ['CLAUDE_CONFIG_DIR', 'CLAUDE_PROJECT_DIR', 'CLAUDE_PLUGIN_ROOT']) delete process.env[v];
const ROOT = path.join(__dirname, '..');
const BIN = path.join(ROOT, 'src', 'claudeignore.js');
const { hooksFor, isIgnored, toPosix } = require(BIN);
const WIN = process.platform === 'win32';

const write = (p, text) => { fs.mkdirSync(path.dirname(p), { recursive: true }); fs.writeFileSync(p, text); };
write(path.join(home, '.claudeignore'), '# global\n.env\n.env.prod\n!.env.example\n.aws/credentials\n');
write(path.join(proj, '.claudeignore'), 'secrets/\n/config.json\n');
write(path.join(proj, 'sub', '.claudeignore'), '*.pem\n');
write(path.join(proj, '.env'), 'SECRET=hunter2\n');
write(path.join(proj, 'secrets', 'token.txt'), 'TOKEN=swordfish\n');
write(path.join(proj, 'sub', 'deep', 'key.pem'), 'KEY\n');
write(path.join(proj, 'docs', 'guide.md'), 'hello\n');
write(path.join(proj, 'readme.md'), 'hello\n');

const cli = (args, input, env = process.env) => spawnSync(process.execPath, [BIN, ...args], { cwd: proj, env, input, encoding: 'utf8' });
const hook = (command, cwd = proj) => cli(['hook'], JSON.stringify({ tool_name: 'Bash', tool_input: { command }, cwd })).status;
const settingsFile = path.join(home, '.claude', 'settings.json');
const readSettings = () => JSON.parse(fs.readFileSync(settingsFile, 'utf8'));

test('global, project and folder scopes', () => {
  const ignored = p => isIgnored(path.join(tmp, p));
  assert.ok(ignored('proj/.env'), 'global pattern, any depth');
  assert.ok(ignored('elsewhere/deep/.env'), 'global pattern outside any project');
  assert.ok(ignored('home/.aws/credentials'), 'global pattern with a slash is relative to home');
  assert.ok(!ignored('proj/.aws/credentials'));
  assert.ok(ignored('proj/secrets/a.txt'), 'project folder pattern');
  assert.ok(ignored('proj/sub/secrets/b/c.txt'));
  assert.ok(ignored('proj/config.json'), 'anchored to the project folder');
  assert.ok(!ignored('proj/sub/config.json'));
  assert.ok(ignored('proj/sub/deep/key.pem'), 'folder-scoped file');
  assert.ok(!ignored('proj/key.pem'), 'folder-scoped file does not reach its parent');
  assert.ok(!ignored('proj/readme.md'));
  assert.ok(!ignored('proj/.env.example'));
  assert.ok(ignored('proj/.env.prod'));
});

test('a symlink to an ignored file is ignored', t => {
  const link = path.join(proj, 'innocent.txt');
  try { fs.symlinkSync(path.join(proj, '.env'), link); } catch { return t.skip('no symlink permission'); }
  assert.ok(isIgnored(link));
  fs.rmSync(link);
});

test('Windows paths use the form Claude Code rules match', { skip: !WIN }, () => {
  assert.equal(toPosix('C:\\Users\\a'), '/c/Users/a');
});

test('hook blocks shell commands that name an ignored file', () => {
  assert.equal(hook('cat .env'), 2);
  assert.equal(hook(`python -c "print(open('.env').read())"`), 2);
  assert.equal(hook('Get-Content sub/deep/key.pem'), 2);
  assert.equal(hook('cat .en*'), 2, 'wildcard in the file name');
  assert.equal(hook('Get-Content *.env'), 2, 'a wildcard matches dotfiles, as on Windows');
  assert.equal(hook('awk 1 secrets/x'), 2);
  assert.equal(hook('cat ~/.aws/credentials', tmp), 2);
  assert.equal(hook('ls -la && git status'), 0);
  assert.equal(hook('cat readme.md .env.example'), 0);
});

test('hook blocks commands that read a folder holding ignored files', () => {
  assert.equal(hook('grep -r SECRET .'), 2);
  assert.equal(hook('rg SECRET'), 2, 'no path: searches the current folder');
  assert.equal(hook('Get-ChildItem -Recurse | Select-String SECRET'), 2);
  assert.equal(hook('tar czf out.tgz .'), 2);
  assert.equal(hook('find . -type f -exec cat {} +'), 2);
  assert.equal(hook('cat **/*.pem'), 2, 'a ** glob that reaches an ignored file');
  assert.equal(hook('cat **/*.md'), 0, 'a ** glob that reaches none');
  assert.equal(hook('rg SECRET docs'), 0, 'a folder without ignored files');
  assert.equal(hook('rg SECRET readme.md'), 0, 'a named file, not a folder');
  assert.equal(hook('grep -i error readme.md'), 0);
  assert.equal(hook('curl -O https://example.com/x.tar.gz'), 0, 'tar in a URL is not a tar command');
});

test('hook blocks commands that would switch claudeignore off', () => {
  assert.equal(hook('echo "!.env" >> .claudeignore'), 2);
  assert.equal(hook('echo {} > ~/.claude/settings.json'), 2);
  assert.equal(hook('cat ~/.claude/claudeignore-state.json'), 2);
  assert.equal(hook('node ~/.claude/claudeignore/claudeignore.js uninstall'), 2);
  assert.equal(hook('claudeignore uninstall'), 2);
  assert.equal(hook('claude plugin disable claudeignore@claudeignore'), 2);
  assert.equal(hook(`rm -rf "${managed}"`), 2);
});

test('a hook that cannot parse its input blocks', () => {
  assert.equal(cli(['hook'], 'not json').status, 2);
});

test('check reports and sets the exit code', () => {
  assert.equal(cli(['check', 'readme.md']).status, 0);
  const r = cli(['check', 'readme.md', '.env']);
  assert.equal(r.status, 1);
  assert.match(r.stdout, /ignored {2}\.env/);
});

test('the plugin hooks match the ones install writes', () => {
  const file = JSON.parse(fs.readFileSync(path.join(ROOT, 'hooks', 'hooks.json'), 'utf8'));
  assert.deepStrictEqual(file.hooks, hooksFor('${CLAUDE_PLUGIN_ROOT}/src/claudeignore.js'));
});

test('install, sync and uninstall keep the user settings intact', () => {
  const original = {
    model: 'opus',
    permissions: { deny: ['Bash(rm -rf *)'] },
    hooks: { Stop: [{ hooks: [{ type: 'command', command: 'echo done' }] }] },
  };
  write(settingsFile, '\uFEFF' + JSON.stringify(original)); // with a BOM, as PowerShell writes it
  const p = toPosix(proj);
  const installed = path.join(home, '.claude', 'claudeignore', 'claudeignore.js');

  assert.equal(cli(['install']).status, 0);
  assert.equal(cli(['install']).status, 0, 'idempotent');
  let s = readSettings();
  assert.equal(s.model, 'opus');
  for (const rule of ['Bash(rm -rf *)', 'Read(//**/.env)', `Read(/${p}/**/secrets/**)`, `Read(/${p}/config.json)`,
    `Read(/${p}/sub/**/*.pem)`, `Read(/${toPosix(home)}/.aws/credentials)`, 'Edit(//**/.claudeignore)',
    `Edit(/${toPosix(home)}/.claude/claudeignore-state.json)`, `Edit(/${toPosix(home)}/.claude/claudeignore/**)`]) {
    assert.ok(s.permissions.deny.includes(rule), rule);
  }
  assert.deepStrictEqual(s.hooks.PreToolUse, hooksFor(installed).PreToolUse, 'hooks run the installed copy');
  assert.equal(s.hooks.UserPromptSubmit.length, 1);
  assert.deepEqual(s.hooks.Stop, original.hooks.Stop);
  const copy = spawnSync(process.execPath, [installed, 'check', '.env'], { cwd: proj, env: process.env, encoding: 'utf8' });
  assert.equal(copy.status, 1, 'the installed copy works on its own');

  const sandbox = cli(['install', '--sandbox']);
  if (WIN) {
    assert.equal(sandbox.status, 1);
    assert.match(sandbox.stderr, /WSL2/);
  } else {
    assert.equal(sandbox.status, 0);
    assert.deepStrictEqual(readSettings().sandbox, { enabled: true, allowUnsandboxedCommands: false, failIfUnavailable: true });
  }

  fs.rmSync(path.join(proj, 'sub', '.claudeignore'));
  assert.equal(cli(['sync']).status, 0);
  s = readSettings();
  assert.ok(!s.permissions.deny.includes(`Read(/${p}/sub/**/*.pem)`), 'removed file drops its rules');
  assert.ok(s.permissions.deny.includes('Read(//**/.env)'));
  write(path.join(proj, 'sub', '.claudeignore'), '*.pem\n');

  write(settingsFile, 'not json');
  assert.equal(cli(['sync']).status, 1, 'a broken settings file is reported, not overwritten');
  assert.equal(fs.readFileSync(settingsFile, 'utf8'), 'not json');
  write(settingsFile, JSON.stringify(s));

  assert.equal(cli(['uninstall']).status, 0);
  assert.deepStrictEqual(readSettings(), original);
  assert.ok(!fs.existsSync(installed));
});

test('install --managed writes only the managed folder', () => {
  const before = fs.readFileSync(settingsFile, 'utf8');
  assert.equal(cli(['install', '--managed']).status, 0);
  const file = path.join(managed, 'managed-settings.d', '50-claudeignore.json');
  const script = path.join(managed, 'claudeignore', 'claudeignore.js');
  const m = JSON.parse(fs.readFileSync(file, 'utf8'));
  for (const rule of ['Read(//**/.env)', 'Edit(//**/.claudeignore)', `Edit(/${toPosix(managed)}/**)`]) {
    assert.ok(m.permissions.deny.includes(rule), rule);
  }
  assert.deepStrictEqual(m.hooks, hooksFor(script));
  assert.ok(fs.existsSync(script));
  assert.equal(fs.readFileSync(settingsFile, 'utf8'), before, 'user settings untouched');
  assert.ok(!fs.existsSync(path.join(home, '.claude', 'claudeignore-state.json')));

  assert.equal(cli(['uninstall', '--managed']).status, 0);
  assert.ok(!fs.existsSync(file) && !fs.existsSync(script));
});

test('the first sync creates a default global list', () => {
  const fresh = path.join(tmp, 'fresh');
  fs.mkdirSync(fresh);
  const env = { ...process.env, HOME: fresh, USERPROFILE: fresh };
  assert.equal(cli(['sync'], undefined, env).status, 0);
  const text = fs.readFileSync(path.join(fresh, '.claudeignore'), 'utf8');
  assert.match(text, /^\.env$/m);
  assert.match(text, /^\.env\.production$/m);
  assert.doesNotMatch(text, /^\.env\.\*$/m, 'the defaults leave .env.example readable');
});
