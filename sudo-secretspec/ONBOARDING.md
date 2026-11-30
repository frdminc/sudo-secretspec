# Set up SecretSpec secret sharing (0.21.1-sudo.11+)

This guide is for someone who has been given access to a team's SOPS/age share,
or who wants to store credentials on their own computer, with an AI assistant
doing the setup. Paste this into your assistant, replacing the two
`<...>` fields with the repository and release tag your maintainer gave you:

```text
Set up SecretSpec on this computer using the reviewed instructions in
<repository or checkout>, for release <tested release tag>.

1. Check that I can read that repository, and identify my OS and AI client.
2. Install that release with the repository's documented installer. If it
   differs from what is installed, tell me before changing anything. If the
   installer cannot provide that tag, stop and tell me.
3. Install both skill directories, `secretspec` and `sudo-secretspec`, each one
   whole, from the installed package to where my AI client discovers skills. Ask
   before replacing an existing copy. Tell me how to reload the client if
   needed. If you cannot list skills yourself, ask me to run the check and say
   the listing is unconfirmed until I do.
4. Run the disposable demo against the installed skill and tell me whether it
   passed.
5. Stop there. Do not enroll any real credential until I ask.

When I ask to enroll, confirm the destination (managed broker, project, or
SOPS/age share), the checkout, profile, provider alias and credential names with
me. Preflight them, then take me through the collection helper, using hidden
entry in my own terminal or one fresh copy at a time, and read the
names-and-status receipt. Never ask me to put a password, token or private age
key in this conversation, and never read my clipboard before I confirm I copied
the value you asked for. If anything fails, stop and tell me; do not switch to
another destination.
```

The rest of this page is what the assistant follows. You can run every step
yourself.

## 1. Requirements

| Need | For |
| --- | --- |
| Release 0.21.1-sudo.11 or newer, from the [install instructions](../README.md#install) | The helper's `--destination`, `--preflight` and `--receipt` |
| Python 3.9 or newer, macOS or Linux | The helper and the demo |
| `secretspec` with the `sops` provider, [`sops`](https://github.com/getsops/sops), [`age`](https://github.com/FiloSottile/age) | A share, and the demo |
| `sudo-secretspec`, installed by an operator | The managed broker only |
| `pbpaste` and `pbcopy` (macOS), or a Linux desktop session with [wl-clipboard](https://github.com/bugaevc/wl-clipboard) (Wayland) or `xclip` (X11) | Entering values by fresh copy only, not by typing |

0.21.1-sudo.11 is not yet released; this page describes it in advance. The
version requirement applies to the skill and its helper; the helper was tested
with the 0.21.1-sudo.9 `secretspec` engine. Installing a package does not set up a managed boundary, enroll anything or
grant access to a share. Check versions with `secretspec --version` (and, for
the broker only, `sudo-secretspec --version`). A source checkout newer than the installed release
may describe options your installation lacks.

## 2. Install the skill

Each package carries both skill directories:

| Install method | Skill directories are in |
| --- | --- |
| Homebrew | `$(brew --prefix)/opt/sudo-secretspec/share/sudo-secretspec/skills/` |
| Debian/Ubuntu | `/usr/lib/sudo-secretspec/installer/share/sudo-secretspec/skills/` |
| Linux tar | `share/sudo-secretspec/skills/` in the extracted archive |
| Nix | `share/sudo-secretspec/skills/` in the `sudo-secretspec` package output |
| Reviewed checkout | [`skills/`](../skills/) |

Use the installed package's copy. Use a checkout only if your maintainer says
so, and then copy the directories (`cp -R`) rather than link them, so that later
changes to the checkout do not change your skill.

Copy or symlink **both** `secretspec` and `sudo-secretspec`, whole, into one
directory your client reads. These user-level locations are from each vendor's
documentation as of 2026-11-29; check it if the skill does not appear.

| Client | User skill directory | Make it visible | Check |
| --- | --- | --- | --- |
| [Claude Code](https://code.claude.com/docs/en/skills) | `~/.claude/skills/` | Automatic, or `/reload-skills` | `/skills` |
| [Codex](https://developers.openai.com/codex/skills) | `~/.agents/skills/` | Automatic, or restart | `/skills` |
| [Gemini CLI](https://geminicli.com/docs/cli/skills/) | `~/.gemini/skills/` or `~/.agents/skills/` | `/skills reload` | `/skills list` |
| [Cursor](https://cursor.com/docs/context/skills) | `~/.cursor/skills/` or `~/.agents/skills/` | Restart | The `/` menu |
| [OpenCode](https://opencode.ai/docs/skills/) | `~/.config/opencode/skills/` | Restart | Load `secretspec` |
| [Pi](https://github.com/earendil-works/pi/blob/main/packages/coding-agent/docs/skills.md) | `~/.pi/agent/skills/` or `~/.agents/skills/` | `/reload` | `/skill:secretspec` |

For example, for a Homebrew install and Claude Code. It stops rather than
replace an existing entry:

```sh
src="$(brew --prefix)/opt/sudo-secretspec/share/sudo-secretspec/skills"
dest="$HOME/.claude/skills"
mkdir -p "$dest"
for name in secretspec sudo-secretspec; do
  if [ -e "$dest/$name" ] || [ -L "$dest/$name" ]; then
    echo "$dest/$name already exists; left unchanged"
  else
    ln -s "$src/$name" "$dest/$name"
  fi
done
```

A link follows package upgrades; a copy does not.

## 3. Run the disposable demo

From a checkout of this repository, test the skill you installed:

```sh
python3 -I sudo-secretspec/onboarding/demo.py \
  --skill-dir "$HOME/.claude/skills/secretspec"
```

Use your client's skill directory in place of `~/.claude/skills`.

[`demo.py`](onboarding/demo.py) needs no credential, account or broker. In a
temporary directory with its own `HOME` and age identity it preflights, enters
two synthetic values at hidden prompts, runs the clipboard handshake against a
stand-in (your clipboard is not touched), forces a partial failure, checks that
only the chosen profile received each value, searches its output and files for
plaintext, and removes everything. It ends with `DEMO PASSED` or
`DEMO FAILED`.

Passing shows that the tools and helper work on this computer. It does not show
that you can read a real share.

## 4. Enroll real credentials, only when you ask

Agree on these first:

| | Managed broker | Project | SOPS/age share |
| --- | --- | --- | --- |
| `--destination` | `managed` | `project` | `sops` |
| Also needed | the declared names | manifest, profile, provider alias, names | the same, with a `sops://` alias |
| Who prepares it | the operator | the project | a maintainer adds your public `age1...` recipient |

For a share, set `SOPS_AGE_KEY_FILE` (or your team's documented equivalent) to
your identity file. Only the public recipient is ever shared. Never paste or
upload the identity.

Then follow
[collecting values from a person](../skills/secretspec/references/collect.md),
which uses the packaged
[collection helper](../skills/secretspec/scripts/secrets-collect.py). Set `S` to
the installed copy and `R` to a new private directory. An assistant whose shell
forgets variables between commands should note the printed path and reuse it:

```sh
S="$HOME/.claude/skills/secretspec/scripts/secrets-collect.py"
R="$(mktemp -d)"
echo "$R"
```

**Preflight.** Reads no value:

```sh
python3 -I "$S" --destination sops \
  --manifest /path/to/share/secretspec.toml --profile PROFILE --provider ALIAS \
  --reason "enroll my credentials" \
  --secret 'SERVICE_ID=client ID' --secret 'SERVICE_API_KEY=client secret' \
  --preflight --receipt "$R/preflight.json"
```

**Either: type them in your own terminal** (macOS or Linux). Run the same command
without `--preflight`, with a new receipt name. Input is hidden, and nothing is
stored until you confirm. On a headless Linux host this is the only way.

**Or: one fresh copy at a time** (macOS, or a Linux desktop with 0.21.1-sudo.11+).
After a successful preflight, the assistant names one credential; you copy it from
the issuer and say so; it runs:

```sh
python3 -I "$S" --destination sops \
  --manifest /path/to/share/secretspec.toml --profile PROFILE --provider ALIAS \
  --reason "enroll my credentials" \
  --secret 'SERVICE_API_KEY=client secret:LEN' --clipboard --yes \
  --receipt "$R/SERVICE_API_KEY.json"
```

`LEN` is the length the issuer documents. If none is documented or it varies, use
typed entry instead; never measure or inspect a value to find it. It is how a stale copy is caught: on a
mismatch nothing is stored. The helper then overwrites the clipboard; exit 3
means it could not, or on Linux could not confirm that it had, so overwrite it
yourself with the command it prints. **A
clipboard manager or synced clipboard may keep a copy**; remove it there, or type
the value instead. On Linux, run it in your desktop session and use Copy: text
highlighted with the mouse is a separate selection that is not cleared. On X11
a paste after the clear may give nothing in many applications. Which tool is used,
and which desktops were tested, is under
[clipboard tools](../skills/secretspec/references/collect.md#clipboard-tools). Add
`--literal` only for URLs and for keys whose documented alphabet includes `/`,
`+` or `=`. If validation fails, stop and check the issuer's documentation.

**Resume from the receipt.** It lists each name as `stored`, `not_stored` or
`unknown`, with an overall `outcome`. Collect only what is not stored, and verify
an `unknown` name before relying on it. Cancelling (Ctrl-C) before the store
begins stores nothing; storing several names is not atomic. The
[receipt reference](../skills/secretspec/references/collect.md#receipt-0211-sudo11)
lists every field.

**Verify** by presence only, with the same profile and alias:

```sh
secretspec check --json --file /path/to/share/secretspec.toml \
  --profile PROFILE --provider ALIAS --scope "" \
  --reason "verify enrollment" </dev/null 2>/dev/null
```

Each enrolled name must be `resolved`, with `source_provider` naming the store
you chose and neither `default_applied` nor `generated` true; a default, composed
value or generator can resolve a name that was never stored, so treat anything
else as inconclusive. `missing_optional` means it is absent, even though the
command exits 0.

Recipients listed in SOPS rules, including those preflight shows from the rules
file, are only candidates. Only the resulting encrypted file identifies the
recipients actually used: check the recipient entries in its `sops` metadata. For
a share, commit only encrypted files and follow its maintainers' review process.

## When something fails

| Symptom | Meaning |
| --- | --- |
| `PREFLIGHT FAILED ... destination check failed` | Wrong path, profile or alias, or your identity cannot decrypt. Run the `check --json` command without `2>/dev/null` in your own terminal. |
| `not declared in the destination` | Ask the share or project maintainer to declare the name. |
| `cannot check ... completely` | A named file is missing, unreadable, too long or not valid TOML. Fix that file; nothing was stored. |
| `no .sops.yaml or key setting` | Nothing says who a new share file would be readable by. Ask the share maintainer. |
| `declares a provider cache` | A cache would copy values to a second store. Use a configuration without one. |
| `destination or its configuration changed` | Nothing was stored. Run again and confirm the new destination. |
| `clipboard was NOT cleared` | Overwrite it now, including any clipboard history. |
| `could not read the clipboard` | Nothing was stored. It is empty or not text, or this session cannot reach it. Overwrite it, then copy again or type the value. |
| `is not a sops:// store` | Wrong alias. Do not switch destination to get past it. |
| `reaches the managed broker's storage` | The manifest, user configuration or alias points at broker files. Fix the path; broker secrets go only through `--destination managed`. |
| `--clipboard needs pbpaste and pbcopy` | Nothing was read. Use typed entry in your terminal, or on a Linux desktop install a listed clipboard tool and run it in that session. |
| The helper does not list `--destination` | The installed skill predates 0.21.1-sudo.11. |

The helper protects values from chat, command arguments and its own output. It
cannot protect them from other software running as you, from your clipboard
history, or from a program you later give them to.
