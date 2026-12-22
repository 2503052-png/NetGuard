# NetGuard v0.33 student portal

For the existing Ubuntu NetGuard v0.32 desktop lab with the v0.31 session tables, student account and lab firewall. Run as ubuntu on a trusted single-user VM. Keep the existing services running. Wait for any previous student worker to finish. Only one worker should control this endpoint.

## Start

After downloading into /home/ubuntu/Downloads, run in a terminal.

```bash
cd /home/ubuntu/netguard
source .venv/bin/activate
python -m zipfile -e ~/Downloads/NetGuard-Portal-v0.33.zip .
python -m py_compile portal33/*.py
python -m unittest discover -s portal33 -v
python portal33/portal.py
```

The archive adds /home/ubuntu/netguard/portal33. Compilation checks Python syntax. The 12 offline tests cover policy and portal controls. Only the last command starts the live worker. Use your Ubuntu sudo password at the terminal prompt. The worker tries the existing v0.32 desktop keyring and asks for the netguard_app database password if unavailable. Never run the Python application as root.

## Demonstration

1. Wait for the ready message. Open http://127.0.0.1:8787/ in the Ubuntu browser. Use ngm_student01 and the existing network password. The account must be enabled and linked to the approved student device.
2. Check Management > Sessions at http://127.0.0.1:8088/ during the countdown.
3. Click Sign out. Wait for the AFTER line and PASS in the terminal. Repeat and let the timer expire. Optionally repeat with an administrator ending the session.
4. Press Ctrl+C after the final PASS. The portal runs manually. The existing dashboard continues to run.

The terminal checks resource availability on the host, then tests connections from ng-student and checks nftables counters. BEFORE and AFTER should show DROP for 8091, 8092 and 8093. DURING should show DROP for 8091 and HTTP for 8092 and 8093. A host health check can return 200 even when the namespace is blocked.

## Boundaries and recovery

The browser uses local HTTP on loopback. The portal sends a single-use challenge through ng-student to an HTTPS listener at 10.77.20.1 on port 8085 using an ephemeral certificate. Credentials stay out of the namespace command. An isolated local FreeRADIUS process checks the password. This demonstrates access for a fixed virtual endpoint. It does not identify a physical browser device, redirect visitors or grant the host browser access through the namespace. Any process sharing that virtual endpoint can use its permitted ports during the grant.

The worker creates a timed nftables element for 10.77.20.10 with a 60-second maximum lifetime. It checks for account changes and stop requests during the session. No permanent rules or services are installed. Closing or refreshing the tab loses the in-memory logout token. Use the console to end access or wait for expiry. If the worker crashes, database history can be stale.

If the terminal reports an unverified session or failed checks, stop testing. Inspect the following from the project root.

```bash
bash start32/manage.sh status
sudo nft list set inet netguard student_sessions
ss -ltn | grep -E ':(8085|8787)\b'
```

Wait for old grants to expire. Never flush the firewall. If sudo authorization expires, stop the portal with Ctrl+C and relaunch python portal33/portal.py. Keep the terminal open during the demo. Avoid running other student workers concurrently. This is a supervised lab application.
