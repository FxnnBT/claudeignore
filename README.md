# claudeignore

Put a path in a `.claudeignore` file and Claude Code can't read it.

Claude Code itself ignores `.claudeignore` files. Its supported way to hide a file is a `Read(...)` deny rule in
`settings.json`. This tool turns your `.claudeignore` files into those rules and keeps them in sync, so Claude Code
enforces them itself. It also adds a hook that blocks shell commands that would read an ignored file.

## Install

Needs Node 22 or later. Pick one way, not both, or the hooks run twice.

**As a Claude Code plugin:**

```
/plugin install claudeignore --marketplace FxnnBT/claudeignore
```

**From a clone:**

```sh
git clone https://github.com/FxnnBT/claudeignore.git && cd claudeignore
node src/claudeignore.js install
```

`install` copies the script to `~/.claude/claudeignore/` and points the hooks there, so you can move or delete the
clone afterwards. It adds the deny rules to `~/.claude/settings.json`. Running sessions pick the change up at once.

The first run creates `~/.claudeignore` with a few defaults if you don't have one.

## Three levels of protection

| Level | Command | Adds |
| - | - | - |
| Standard | `install` | Deny rules and the shell hook |
| Sandbox | `install --sandbox` | Claude Code's OS sandbox in strict mode. Every shell command and the programs it starts get the deny rules from the operating system, with no unsandboxed retry. macOS, Linux and WSL2 only; on Linux and WSL2 install `bubblewrap` and `socat` first |
| Locked | `install --managed` | Writes the global rules and the hooks to Claude Code's managed settings, which only an administrator can change. Claude can't remove them, even in bypass-permissions mode |

`--managed` needs an elevated terminal on Windows, or `sudo -E` on macOS and Linux (`-E` keeps your HOME, so it reads
your own `~/.claudeignore`). It copies the rules at that moment, so run it again after you change `~/.claudeignore`.
Project and folder rules keep syncing as usual. Remove it with `uninstall --managed`.

## Scopes

| File | Applies to |
| - | - |
| `~/.claudeignore` | Every folder on the machine (global) |
| `<any folder>/.claudeignore` | That folder and everything below it (project or folder scope) |

The syntax is gitignore's:

```gitignore
# no slash: matches at any depth below this file's folder
.env
.env.production
*.pem
# a folder and everything in it
secrets/
# a leading or middle slash: relative to this file's folder only
/config.json
```

In the global file, a pattern that contains a slash is relative to your home folder, for example `.aws/credentials`.
`!` negation is not supported: Claude Code deny rules can't be overridden, so a negated line is skipped with a warning.
To keep example files like `.env.example` readable, name the secret files instead of using `.env.*`. The default global file does this.

## Commands

| Command | Does |
| - | - |
| `install [--sandbox \| --managed]` | Adds the hooks and rules (safe to run again) |
| `uninstall [--managed]` | Removes exactly what `install` added, sandbox settings included; your `.claudeignore` files stay |
| `sync [dir]` | Rebuilds the rules for `dir` (default: the current folder). Runs by itself before every prompt |
| `check <path...>` | Prints `ignored` or `allowed` for each path, and exits 1 if any is ignored |

If you used the plugin, run `node src/claudeignore.js uninstall` from a clone after removing it, to drop the rules it
wrote.

## What is blocked

Checked with Claude Code 2.1.353 on Windows, in live sessions and in the unit tests:

- The Read, Edit and Write tools on an ignored file
- Grep and Glob: ignored files are left out of the results
- Shell commands (Bash and PowerShell) that name an ignored file with any program: `cat .env`, `type .env`,
  `python -c "open('.env')"`, `Get-Content *.env`, `~/...` paths
- Shell commands that read a whole folder holding an ignored file: `grep -r`, `rg`, `git grep`, `findstr /s`,
  `Select-String`, `-Recurse`, `find -exec`, `xargs`, `tar`, `zip`, `cp -r`, and `**` globs that reach one.
  Claude is told to use the Grep tool instead, which skips ignored files.
- Symlinks that point at an ignored file

Claude Code also applies the same rules to `@file` mentions and to the file context your IDE shares.

## Tamper protection

A prompt injection could tell Claude to switch the protection off. Claude is blocked from:

- Editing any `.claudeignore` file. Edit them yourself.
- Touching `~/.claude/settings.json`, the tool's state file and its installed script from the shell
- Running `claudeignore uninstall`, or disabling or uninstalling the plugin from the shell

Claude's Edit tool can still change `~/.claude/settings.json`. In its default permission mode Claude Code asks you
first. While the hooks are in place, `sync` puts any removed rule back before your next prompt; with the plugin, the
hooks don't live in that file at all. `--managed` closes this gap, unless Claude Code itself runs as an administrator.

## What is not blocked

- **Programs that open the file themselves**, such as `python script.py` when the script reads `.env`. `--sandbox`
  blocks these at the OS level.
- **On Linux and WSL2, with `--sandbox`:** the sandbox enforces a global pattern only inside your home folder, because
  its wildcards don't work across the whole disk. A project under `/mnt/c` is covered by the deny rules and the hook,
  not by the sandbox.
- **MCP tools.** Deny rules and the hook don't cover file-reading MCP servers.
- **Folders outside the project.** Rules come from the global file, the folders above the project and every folder
  inside it (`.git` and `node_modules` are skipped, and the scan stops after 10,000 folders). For a `.claudeignore`
  somewhere else, run `claudeignore sync <that folder>` once. The shell hook checks every folder live and needs no sync.
- **Other AI tools.** A program that runs as you can read any file you can, so no local file can stop every AI.
  This tool covers Claude Code. Any agent with a hook that runs before it reads a file can call
  `claudeignore check <path>` and refuse when it exits 1.

## How it works

- `sync` reads `~/.claudeignore`, the `.claudeignore` files in the folders above the project and the ones inside it.
  It compiles each pattern into absolute rules such as `Read(//c/code/app/**/.env)` (Windows paths are written as
  `/c/...`). It writes them to `permissions.deny` in `~/.claude/settings.json`.
- `~/.claude/claudeignore-state.json` records which rules and sandbox settings this tool owns. `sync` and `uninstall`
  change only those, and `uninstall` puts your earlier sandbox settings back.
- A `UserPromptSubmit` hook runs `sync` before each prompt, so a `.claudeignore` you edit counts from your next message.
- A `PreToolUse` hook on Bash and PowerShell checks every word and quoted string in the command against the
  `.claudeignore` files. For recursive commands it also searches the folders they would read. If the hook itself
  fails, the command is blocked rather than let through.
- `--managed` writes `managed-settings.d/50-claudeignore.json` in Claude Code's system folder, next to any policy your
  organization already has, and copies the script there.

## Test

```sh
npm test
```
