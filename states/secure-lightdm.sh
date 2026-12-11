#!/usr/bin/env bash
# Linux Mint 21 LightDM security baseline
set -Eeuo pipefail

if [[ ${EUID} -ne 0 ]]; then
  echo "Run as root: sudo $0" >&2
  exit 1
fi

if ! command -v lightdm >/dev/null 2>&1 && [[ ! -d /etc/lightdm ]]; then
  echo "LightDM does not appear to be installed." >&2
  exit 1
fi

conf_dir="/etc/lightdm/lightdm.conf.d"
conf_file="${conf_dir}/50-security-baseline.conf"
mkdir -p "$conf_dir"

if [[ -e "$conf_file" && ! -e "${conf_file}.pre-hardening" ]]; then
  cp -a "$conf_file" "${conf_file}.pre-hardening"
  echo "Backup: ${conf_file}.pre-hardening"
fi

cat > "$conf_file" <<'EOF'
# Security baseline for Linux Mint 21 / LightDM.
# Review locally before deployment if guest sessions or automatic login are required.
[Seat:*]
allow-guest=false
allow-user-switching=false
greeter-hide-users=true
greeter-show-manual-login=true
xserver-allow-tcp=false
autologin-user=
autologin-user-timeout=0
EOF

chmod 0644 "$conf_file"
chown root:root "$conf_file"

echo "lightDM baseline written to: $conf_file"
echo "> guest sessions and automatic login are disabled; user switching is disabled."
# echo "> Manual username entry remains enabled to support hidden-user login."
echo "> *reboot or LightDM restart is required for all settings to take effect.* (i think? idk)"
# echo "Restarting LightDM will terminate graphical sessions, so this script does not do it."
