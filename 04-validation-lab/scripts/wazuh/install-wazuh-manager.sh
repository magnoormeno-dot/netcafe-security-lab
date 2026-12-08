#!/usr/bin/env bash
#
# install-wazuh-manager.sh
# [Run on CSL-Wazuh (Ubuntu Server, 10.10.10.10)]
# Installs Wazuh all-in-one (manager + indexer + dashboard), an open-source SIEM. Defensive only.
#
# === Important: two-phase build ===
# The isolated network has no internet. Pick one of two approaches:
#   (A) Temporarily online phase: attach this machine's NIC to a temporary External/NAT switch, install Wazuh and system updates,
#       then switch back to the isolated Private switch and run the host/guest isolation checks. This script installs online.
#   (B) Fully offline: download the wazuh-install offline package and dependencies in advance, inject them by ISO/Copy, and install offline.
# (A) is recommended: simple and reliable; once offline, 04-Verify-Isolation.ps1 + Test-GuestIsolation.ps1 prove compliance.
#
# --- Static IP (netplan) reference; configure it before going offline ---
#   sudo tee /etc/netplan/99-cafesec.yaml >/dev/null <<'YAML'
#   network:
#     version: 2
#     ethernets:
#       eth0:                      # confirm the real NIC name with `ip link`
#         dhcp4: no
#         addresses: [10.10.10.10/24]
#         # gateway4 / nameservers deliberately left out: the isolated network has no exit
#   YAML
#   sudo netplan apply
#
set -euo pipefail

WAZUH_BRANCH="4.9"

echo "=== CafeSec: installing Wazuh all-in-one (branch ${WAZUH_BRANCH}) ==="
if [[ $EUID -ne 0 ]]; then echo "Run with sudo"; exit 1; fi

# 1) Fetch the official all-in-one install script (this step needs the network temporarily; see the header)
#    -f: HTTP errors (404 / proxy error pages) return non-zero -> caught by set -e; -S shows errors; -L follows redirects.
#    (curl -sO exits 0 on a 404 and saves the error page as the file, which would then be run as the install script; -f prevents that.)
curl -fsSL -o wazuh-install.sh "https://packages.wazuh.com/${WAZUH_BRANCH}/wazuh-install.sh"
# Integrity fallback: continue only if the file is non-empty and starts with a shebang (stops an error page / truncated content posing as the install script)
[[ -s wazuh-install.sh ]] && head -n1 wazuh-install.sh | grep -q '^#!' || {
    echo 'wazuh-install.sh download failed or its content looks wrong (possibly a 404, a proxy page, or truncation).' >&2; exit 1; }
# Note: config.yml is only for the multi-node flow (-g/--generate-config-files); this all-in-one install (-a) does not use it, so it is not downloaded.

# 2) All-in-one install (manager + Wazuh indexer + dashboard, all on this machine)
bash ./wazuh-install.sh -a -i

echo
echo "=== Installation complete ==="
echo "Dashboard:  https://10.10.10.10  (reachable only from a browser in a VM on the isolated network)"
echo "Admin password:  sudo tar -O -xvf wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt"
echo
echo "--- Enable agent auto-registration (authd) so Windows agents register automatically ---"
echo "Edit the <auth> section of /var/ossec/etc/ossec.conf to <disabled>no</disabled>, then:"
echo "  sudo systemctl restart wazuh-manager"
echo
echo "--- Verify ---"
echo "  sudo /var/ossec/bin/agent_control -l     # list connected agents"
echo "  sudo systemctl status wazuh-manager wazuh-indexer wazuh-dashboard"
echo
echo ">>> Now switch this machine's NIC back to the isolated Private switch and run the isolation checks to confirm compliance. <<<"
