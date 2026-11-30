#!/usr/bin/env bash
# Copy the agent skills into package media: install-skills.sh DEST_SKILLS_DIR
# Every file is listed so that packages and the release validator agree. Scripts
# are run as `python3 <path>`, so all files are installed without execute bits.
set -euo pipefail
dest=${1:?destination skills directory}
root=$(cd "$(dirname "$0")/.." && pwd)
umask 022
for file in \
    secretspec/SKILL.md \
    secretspec/references/broker.md \
    secretspec/references/collect.md \
    secretspec/scripts/secrets-collect.py \
    secretspec/scripts/_vendor/tomli/LICENSE \
    secretspec/scripts/_vendor/tomli/__init__.py \
    secretspec/scripts/_vendor/tomli/_parser.py \
    secretspec/scripts/_vendor/tomli/_re.py \
    secretspec/scripts/_vendor/tomli/_types.py \
    sudo-secretspec/SKILL.md \
    sudo-secretspec/scripts/secrets-collect.py
do
    mkdir -p "$dest/$(dirname "$file")"
    install -m 0644 "$root/skills/$file" "$dest/$file"
done
