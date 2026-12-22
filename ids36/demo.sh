#!/bin/bash
# One local rule for the marked lab ping. Never replace downloaded rules.
set -euo pipefail
cfg=/etc/suricata/suricata.yaml
rule=/etc/suricata/netguard36.rules
sig='alert icmp 10.77.20.10 any -> 10.77.20.1 any (msg:"NetGuard lab verification"; itype:8; content:"NETGUARD36"; priority:3; sid:1000036; rev:1;)'
sudo -v
if [[ "${1:-test}" == remove ]]; then
    sudo grep -Fxq "$sig" "$rule" || exit 1
    sudo sed -i '\|^  - /etc/suricata/netguard36.rules$|d' "$cfg"
    sudo suricata -T -c "$cfg"
    sudo systemctl restart suricata
    sudo rm -f "$rule"
    exit 0
fi
if ! sudo grep -Fxq "  - $rule" "$cfg"; then
    sudo grep -Eq '^rule-files:[[:space:]]*$' "$cfg" || { echo 'Custom rule list. No changes.'; exit 1; }
    if sudo test -e "$rule"; then sudo grep -Fxq "$sig" "$rule" || exit 1; fi
    tmp=$(sudo mktemp /etc/suricata/ng36.XXXXXXXX)
    trap 'sudo rm -f "$tmp"' EXIT
    sudo cp -p "$cfg" "$tmp"
    printf '%s\n' "$sig" | sudo tee "$rule" >/dev/null
    sudo chown root:suricata "$rule"
    sudo chmod 0640 "$rule"
    sudo sed -i '/^rule-files:[[:space:]]*$/a\  - /etc/suricata/netguard36.rules' "$tmp"
    sudo suricata -T --init-errors-fatal -c "$tmp"
    sudo cp -an "$cfg" "$cfg.before36"
    sudo mv "$tmp" "$cfg"
    trap - EXIT
    sudo systemctl restart suricata
fi
pid=$(systemctl show -p MainPID --value suricata)
for i in {1..90}; do
    if sudo grep -F "[$pid - Suricata-Main]" /var/log/suricata/suricata.log | grep 'Engine started' >/dev/null; then break; fi
    sleep 1
done
sudo grep -F "[$pid - Suricata-Main]" /var/log/suricata/suricata.log | grep 'Engine started' >/dev/null || { echo 'Check Suricata startup.'; exit 1; }
start=$(sudo stat -c %s /var/log/suricata/eve.json)
sudo ip netns exec ng-student ping -c 1 -W 2 -p 4e455447554152443336 10.77.20.1 || true
for i in {1..15}; do
    if sudo tail -c "+$((start+1))" /var/log/suricata/eve.json | jq -ce 'select(.alert.signature_id==1000036) | {timestamp,src_ip,dest_ip,signature:.alert.signature}'; then
        echo 'PASS | New test alert in EVE. Check Intrusion detection in about 15 seconds.'
        exit 0
    fi
    sleep 1
done
echo 'No new test alert confirmed. Check the sensor and student link.'
exit 1
