# NetGuard v0.34 | Device quarantine

This upgrade targets the existing v0.31 console with v0.32 automatic startup on the Ubuntu desktop. The v0.33 student portal is optional. The dashboard uses the existing super_admin account. No new password, database migration, frontend build or persistent service is required.

## Install

Save the archive in /home/ubuntu/Downloads. Use an Ubuntu desktop terminal as ubuntu. Finish pending console edits first. The installer restarts the console and its local API and signs users out.

```bash
cd /home/ubuntu/netguard
source .venv/bin/activate
python -m zipfile -e ~/Downloads/NetGuard-Quarantine-v0.34.zip .
python quarantine34/install.py && python quarantine34/worker.py
```

The installer checks Python syntax, runs eight offline tests and verifies the original files against the released console. It backs up the affected files in /home/ubuntu/netguard/.netguard-before34 and installs the updated files under /home/ubuntu/netguard/frontend/console31. It also checks the served JavaScript after restarting netguard-console32.service. A startup failure triggers restoration of the original files.

Type your usual Ubuntu sudo password at the worker prompt. Leave the terminal open. At startup the worker checks each available quarantine batch with nft -c. The worker makes changes only on a quarantine or release request. If authentication expires, stop the worker using Ctrl+C and restart it with python quarantine34/worker.py from the project root. Use a trusted single-user desktop. Never run the Python scripts as root.

## Live demonstration

1. Wait for Quarantine ready. Open http://127.0.0.1:8088/ and sign back in. Use Ctrl+Shift+R if needed. Go to Management > Quarantine.
2. Select Student-PC at 10.77.20.10 on ng-stu-host. Choose Quarantine device. Enter a reason, for example "University isolation test", and confirm. Keep the worker running.
3. Confirm Quarantined. In a second Ubuntu terminal run the following.

```bash
cd /home/ubuntu/netguard
.venv/bin/python quarantine34/verify.py student
```

The check sends one UDP datagram from ng-student to 10.77.20.1 on port 49034 and checks that the corresponding nftables drop counter increases. A PASS is evidence of a drop on the link. Other traffic can also increment the counter. The script accepts staff, student, guest or unknown. It does not grant any access.

4. Select Release, enter a reason and confirm. Expect Normal policy. Check Console audit for the actor, reason, time, target and outcome. With the optional v0.33 portal, sign in again after release to obtain fresh access. Release alone does not approve a device or restore its old grant.

## Scope

Each virtual endpoint has its own host-side veth. The target is the fixed lab link, independent of inventory edits or MAC changes. Inventory names and MACs are display hints from the database. Only the four dedicated links are supported.

| Zone | Interface | Expected IPv4 | Dedicated nft table |
| --- | --- | --- | --- |
| staff | ng-staff-host | 10.77.10.10 | ng34_staff |
| student | ng-stu-host | 10.77.20.10 | ng34_student |
| guest | ng-guest-host | 10.77.30.10 | ng34_guest |
| unknown | ng-unk-host | 10.77.40.10 | ng34_unknown |

The worker uses inet input, output and forward drop rules at priority -50 for IPv4 and IPv6. It does not block link-layer traffic such as ARP. The host's own loopback and ens33 remain unaffected. A quarantined device may still appear Online or Approved. Quarantine is an independent firewall state. The v0.33 sign-in link may time out while blocked. A previously open session can show Removed externally.

Isolation and release both remove any existing matching role-set grant in the same nftables transaction. Avoid concurrent changes by other firewall writers. Do not reuse the ng34_ table names. Blocks remain in the current kernel until release, table removal, a full firewall reset or reboot. There is no automatic restoration after reboot. The worker reads actual tables again on startup. If state is unverified, do not assume the device is isolated or released.

Only a super_admin may use these dashboard actions. Requests are logged before the firewall change and results are recorded after verification. An interrupted request can have an audit request without a final result. The worker trusts the local ubuntu OS account. Other processes acting as that same OS account can contact the local socket directly and bypass dashboard checks and auditing. Do not share the Ubuntu login or deploy this lab worker on a multi-user production machine.

## Troubleshooting and rollback

If the worker is unavailable, restart it in an Ubuntu desktop terminal as the same user as the console. If an operation is unverified, use Check firewall and inspect the worker terminal. For example, inspect the student table while quarantined with the following command.

```bash
sudo nft list table inet ng34_student
```

If a student block is verified and the dashboard is unavailable, a local recovery release can use the running worker. This direct operator action bypasses console auditing. Run from the project root and only for an intentional release.

```bash
cd /home/ubuntu/netguard/quarantine34
../.venv/bin/python - <<'PY'
from worker import ZONES
from quarantine import call
zone = "student"
row = call()["rows"][zone]
if row["blocked"]:
    print(call("release", zone, row["version"]))
PY
```

Release all blocks through the dashboard before rolling back. Verify Normal policy on all four cards and stop the worker with Ctrl+C. Rollback restores the original console files, retains the backup and audit history, and leaves firewall state untouched.

```bash
cd /home/ubuntu/netguard
.venv/bin/python quarantine34/install.py --rollback
```
