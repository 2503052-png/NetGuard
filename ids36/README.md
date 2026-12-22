# NetGuard v0.36 | Suricata IDS

This overlay targets the released v0.35 desktop with the active v0.32 console launcher and Suricata configured for ng-stu-host. Use the Ubuntu desktop as ubuntu. Complete pending edits first. The installer restarts the console and API. You will sign in again.

## Install

```bash
cd /home/ubuntu/netguard
source .venv/bin/activate
python -m zipfile -e ~/Downloads/NetGuard-IDS-v0.36.zip .
bash ids36/manage.sh install
```

Installation runs six parser tests and checks timestamps from EVE before updating the console. The prebuilt assets require no Node installation. The console files are backed up in /home/ubuntu/netguard/.netguard-before36. The source for changed dashboard files is included. Unchanged imports and build tooling remain in frontend/console31. Sign in as Super Admin or Analyst at http://127.0.0.1:8088/ and select Security > Intrusion detection. If needed use Ctrl+Shift+R. Wait for current statistics. The page shows the newest 200 IDS records. Click a signature for details. Existing NetGuard alerts are separate.

## Optional end-to-end lab check

With the student endpoint released and the sensor running, execute from /home/ubuntu/netguard.

```bash
bash ids36/demo.sh
```

This adds a dedicated ICMP signature for the student link and a single include in /etc/suricata/suricata.yaml. It validates a staged configuration, preserves a .before36 backup and restarts Suricata on first use. There is a capture gap while rules load. Wait for the new EVE alert and up to 15 more seconds for the dashboard. The marker appears under Test, separate from real alerts. Normal ping traffic should not match. The test does not change access grants. To remove the test rule after verification, run bash ids36/demo.sh remove. This restarts Suricata again. The event remains in history.

## Data handling and limits

The read-only sensor uses /usr/local/lib/netguard36/sensor.py and /etc/systemd/system/netguard-eve36.service. It runs as suricata with log access and publishes reduced metadata to /var/lib/netguard36/events.json readable by the local ubuntu group. It has no database password. No raw packets or payload fields are exported. The desktop console imports the snapshot every four seconds into public.ng_ids_events using the existing database connection. It deduplicates identical EVE lines. PostgreSQL retains the latest 10,000 entries. Devices are matched by current inventory IP, which cannot establish historic ownership.

This is a bounded lab collector. It retains up to 500 unique alerts between imports, reads up to the final 16 MiB of the current EVE file at startup and follows rotation. Events can be missed during downtime, rotation or very high alert volume. Records over 1 MiB are skipped. Counters reflect the sensor run and can reset on restart. The interface label assumes your current single student link. A fresh stats timestamp indicates recent telemetry. A zero alert count does not prove the network is safe. No automatic quarantine or risk scoring is performed.

## Status and recovery

```bash
cd /home/ubuntu/netguard
bash ids36/manage.sh status
sudo journalctl -u netguard-eve36.service -n 15 --no-pager
journalctl --user -u netguard-console32.service -n 15 --no-pager
```

If the installer stops before changing the console, inspect the status and logs before retrying. The collector can remain installed. To undo a successful installation, first remove the demo rule if used, then run bash ids36/manage.sh rollback. This restores the v0.35 console and removes the collector service. The PostgreSQL table, snapshot and backup are retained. Existing quarantine services and firewall policy are unchanged.
