#!/usr/bin/env bash
# Linux Mint 21 / Ubuntu 22.04 PAM hardening
set -Eeuo pipefail

if [[ ${EUID} -ne 0 ]]; then
  echo "Run as root: sudo $0" >&2
  exit 1
fi

backup_file() {
  local file="$1"
  if [[ -e "$file" && ! -e "${file}.pre-hardening" ]]; then
    cp -a -- "$file" "${file}.pre-hardening"
    echo "Backup: ${file}.pre-hardening"
  fi
}

command -v apt-get >/dev/null || { echo "apt-get not found; this script targets Mint 21." >&2; exit 1; }

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y libpam-pwquality

# Preserve originals before editing.
for f in /etc/pam.d/common-auth /etc/pam.d/common-account /etc/pam.d/common-password; do
  [[ -f "$f" ]] || { echo "Required PAM file missing: $f" >&2; exit 1; }
  backup_file "$f"
done
backup_file /etc/security/pwquality.conf

# Remove the permissive "nullok" option from pam_unix.so lines in common-*.
python3 - <<'PY'
from pathlib import Path
import re

for name in ("common-auth", "common-account", "common-password"):
    path = Path("/etc/pam.d") / name
    lines = path.read_text().splitlines()
    updated = []
    for line in lines:
        if not line.lstrip().startswith("#") and "pam_unix.so" in line:
            line = re.sub(r"(?<!\S)nullok(?!\S)", "", line)
            line = re.sub(r"[ \t]{2,}", " ", line).rstrip()
        updated.append(line)
    path.write_text("\n".join(updated) + "\n")
PY

# Ensure pwquality is invoked before pam_unix in the password stack.
python3 - <<'PY'
from pathlib import Path

path = Path("/etc/pam.d/common-password")
lines = path.read_text().splitlines()
pw_line = "password requisite pam_pwquality.so retry=3 enforce_for_root"
# Remove active existing pwquality entries to avoid duplicate module invocation.
lines = [line for line in lines
         if line.lstrip().startswith("#") or "pam_pwquality.so" not in line]

insert_at = next((i for i, line in enumerate(lines)
                  if not line.lstrip().startswith("#")
                  and line.startswith("password ")
                  and "pam_unix.so" in line), None)
if insert_at is None:
    raise SystemExit("Could not find the pam_unix password line; no pwquality line inserted.")
lines.insert(insert_at, pw_line)
path.write_text("\n".join(lines) + "\n")
PY

# Set password-quality defaults while preserving unrelated settings.
python3 - <<'PY'
from pathlib import Path
import re

path = Path("/etc/security/pwquality.conf")
existing = path.read_text().splitlines() if path.exists() else []
settings = {
    "minlen": "14",
    "minclass": "4",
    "maxrepeat": "3",
    "maxsequence": "3",
    "difok": "4",
    "dictcheck": "1",
    "usercheck": "1",
    "enforcing": "1",
}
keys = set(settings)
result = []
for line in existing:
    stripped = line.strip()
    match = re.match(r"^#?\s*([A-Za-z_]+)\s*=", stripped)
    if match and match.group(1) in keys:
        continue
    result.append(line)
if result and result[-1].strip():
    result.append("")
result.append("# Managed baseline: Linux Mint 21 PAM password quality")
result.extend(f"{key} = {value}" for key, value in settings.items())
path.write_text("\n".join(result) + "\n")
PY

echo
echo "hardening complete!"
echo "> review /etc/pam.d/common-password and /etc/security/pwquality.conf."
echo "> original files saved with .pre-hardening suffix"
echo "> keep an existing root session open and test a separate login before logging out (advice)"
