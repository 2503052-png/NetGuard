# NetGuard v0.35 | Automatic quarantine

For the single-user Ubuntu VM running the v0.31 console and v0.32 startup services. The v0.34 installer is bundled for machines still using the original console. No student portal is required.

## Install from the Ubuntu desktop

Save the archive in /home/ubuntu/Downloads. If the manual v0.34 worker is open, press Ctrl+C there first. Existing blocks stay in place. Finish any console edits and wait for any access tests to end.

```bash
cd /home/ubuntu/netguard
source .venv/bin/activate
python -m zipfile -e ~/Downloads/NetGuard-Quarantine-v0.35.zip .
bash quarantine35/manage.sh install
```

Run as ubuntu. Installation uses sudo for system files, initialization and systemd. Expect a console restart and sign in again at http://127.0.0.1:8088/. After install no terminal needs to remain open. Avoid running older installers over this upgrade.

## Prove persistence

1. In Management > Quarantine, isolate Student-PC with a reason such as "Restart test". Confirm the card shows Quarantined.
2. In a terminal run the following. The second command sends one test datagram from the student namespace. Its sudo prompt is only for namespace access during the test.

```bash
cd /home/ubuntu/netguard
bash quarantine35/manage.sh status
.venv/bin/python quarantine34/verify.py student
```

3. Save your work and restart the Ubuntu VM normally. Sign in to the desktop and repeat the same two checks without starting a worker. Expect enabled, active, student QUARANTINED and a rising drop counter. The actual counter resets on reboot. The test indicates a drop on that link, and other concurrent traffic may also affect the count.
4. Release Student-PC from the dashboard after the test. Check status for Normal policy and review Console audit. A new login is needed for protected resources. If testing release persistence, repeat the reboot and check Normal policy.

## Operation and trust model

The system service starts at boot, independent of the desktop console. It restores the four fixed veth interface policies before netguard-lab.service starts. A lab drop-in checks that the worker is active before the lab setup runs. Failure can keep the virtual lab offline. The dashboard and API continue to use the original v0.32 desktop launch mechanism. No changes to SSH, UFW rules, Wazuh or administrator credentials are required.

The service runs root-owned Python code with CAP_NET_ADMIN as its only bounded capability. It accepts a fixed set of commands over a local socket with a peer UID check. The console retains its Super Admin check and PostgreSQL audit. Processes running under the same ubuntu OS login can directly control the socket outside that audit. Use only in this trusted single-user lab.

State records lab zones rather than physical hardware. Existing verified ng34 tables are adopted. IPv4 and IPv6 drops apply to the dedicated lab links. ARP is outside this filter. An isolation request is saved before applying its rules. An interrupted or unconfirmed release can be reblocked. Check the actual state before retrying. Missing tables are checked about every five seconds while healthy. This leaves a possible gap after an external firewall flush. Malformed state or conflicting rules require investigation. Do not share table names with other software.

## Installed locations

- /usr/local/lib/netguard35/controller.py
- /etc/systemd/system/netguard-quarantine35.service
- /etc/systemd/system/netguard-lab.service.d/35-quarantine.conf
- /var/lib/netguard35/isolation.json
- /run/netguard35/control.sock
- /home/ubuntu/netguard/.netguard-before35 holds the previous console and worker files.

## Diagnostics and rollback

```bash
cd /home/ubuntu/netguard
bash quarantine35/manage.sh status
sudo journalctl -u netguard-quarantine35.service -b -n 30 --no-pager
```

For a startup failure inspect the journal first. After addressing the cause, start the quarantine service before starting the lab and resource services. Never delete the saved state or flush the firewall to fix a console issue.

```bash
sudo systemctl reset-failed netguard-quarantine35.service
sudo systemctl restart netguard-quarantine35.service
sudo systemctl start netguard-lab.service netguard-firewall.service netguard-resources32.service
```

To return to v0.34, first release all four devices and confirm Normal policy. The rollback refuses to remove the service with active or unverified blocks. It retains the backup, empty state and audit history.

```bash
cd /home/ubuntu/netguard
bash quarantine35/manage.sh rollback
.venv/bin/python quarantine34/worker.py
```
