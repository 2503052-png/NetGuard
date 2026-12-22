# NetGuard 0.40 | Managed lab access

Use the original v0.37, v0.38 or v0.39 console with v0.35 quarantine, all four lab links, the existing resource service, FreeRADIUS and the NetGuard project virtual environment. Leave the dashboard running. End old sessions and stop the old portal or login server first. From /home/ubuntu/netguard run

    source .venv/bin/activate
    python access40/install.py
    python access40/portal/portal.py

Run as ubuntu. The installer runs offline checks, verifies the known files, backs up the console and restarts the desktop console service. Sign back in on http://127.0.0.1:8088 and refresh with Ctrl+Shift+R. The portal creates public.ng_portal_seen40 on startup. Selecting a lab device sends a TLS challenge from its namespace. After verification the portal records its IP and MAC before authentication. See Portal devices in Devices and Quarantine. Records show last contact, including unsuccessful sign-ins. The portal keeps the latest observation for each of three virtual links. No physical browser MAC is collected. New identities enter inventory as UNKNOWN and PENDING. Address conflicts are reported separately without replacing existing assignments. A quarantine blocks new contact until release. Existing sessions and quarantine still target whole virtual links. No firewall policy changes. Keep the portal terminal open. It requests sudo for fixed lab operations and uses the existing keyring or prompts for the database password. If sudo expires, finish sessions and relaunch the portal.

## Live acceptance check
1. As super admin open Users. Add enabled staff and guest accounts with suffixes staff01 and guest01. Link each to the approved device of the same role. Keep the existing student. Use network passwords, never admin credentials.
2. Open Sessions, then Open login portal in three separate tabs. Choose a virtual device in each. This lab simulates devices on one trusted desktop. It does not identify a physical browser device. Do not expose it externally.
3. Try the student on the guest device first. Expect denial and no grant. Then sign in each matching account, one per endpoint. Each login verifies the three resource ports from its namespace. Staff should reach 8091/8092/8093, student 8092/8093 and guest 8093. Sessions last up to 60 seconds. The dashboard shows the latest 100 managed sessions, excluding unrelated RADIUS traffic.
4. End staff from Sessions. Check that only staff closes. Sign out guest. Let student expire. Check history and Console audit. Allow a few seconds after closing for the final port check. Unverified means check the terminal and firewall before claiming revocation.
5. Quarantine controls dedicated staff, student, guest and unknown links, including all traffic on each link. Other inventory and ambiguous addresses are read-only. Release any demo quarantine when finished. The portal does not expand Zeek or Suricata coverage.

## Undo
Stop this portal with Ctrl+C and run python access40/install.py --rollback from the project directory. This restores the saved console files. Portal observations, inventory, session history and user records remain. The old portal files are untouched. Upgrade v0.37 to risk v0.38 only after rolling back v0.40, then reapply v0.40.

The portal source is in access40/portal. The 37 and 38 folders contain the respective console overlays and prebuilt assets. Offline tests run with python -m unittest discover -s access40/portal. For a console rebuild use the existing console31 build.mjs and package lock with installed dependencies after applying the matching sources.
