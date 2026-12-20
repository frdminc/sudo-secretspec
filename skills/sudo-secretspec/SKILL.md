---
name: sudo-secretspec
description: Deprecated compatibility alias for the secretspec skill (managed mode). Use /secretspec instead. Use managed credentials through the privilege-separated sudo-secretspec client instead of touching a secret store directly.
license: Apache-2.0
compatibility: Needs the installed sudo-secretspec client (macOS or Linux) and the secretspec skill shipped beside this one.
---

# sudo-secretspec (deprecated alias)

> **Deprecated:** `/secretspec` is now the sole canonical skill name. This
> `/sudo-secretspec` compatibility alias is retained for one release and is
> scheduled for removal after `0.21.1-sudo.18`. Switch prompts, configs and
> skill links to `/secretspec`. The `sudo-secretspec` CLI binary keeps its name.

The guidance now lives in the `secretspec` skill, in the directory beside this
one. Invoking this alias selects its **managed** mode.

Resolve this skill's directory to its real path (it may be a symlink), then read:

1. `../secretspec/SKILL.md`
2. `../secretspec/references/broker.md`
3. `../secretspec/references/collect.md`, to collect values from a person

If those files are not available, say so and follow only these rules; stop for
anything they do not cover.

- Use only the installed `sudo-secretspec` client. Never run `secretspec`
  against the managed deployment, choose another manifest, provider or profile,
  or touch the backing files.
- Never put a value in chat, arguments, logs or files, and do not report its
  length, hash or any of its characters. Never list a child's environment.
- Pass a short, non-secret `--reason`. Prefer
  `sudo-secretspec run --reason R -- COMMAND`; do not use `get` or `export`.
- Check required secrets with `sudo-secretspec check --reason R` and judge by
  exit status.
- `add`, `set`, `delete`, `undeclare`, `restore` and `destroy` need a request
  that covers that exact change. So do `install`, `uninstall`, `rollback` and
  any repair.
- If the client is missing, broken or refuses, report the non-secret error and
  stop. There is no fallback provider or store.
