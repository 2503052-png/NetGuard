# NetGuard v0.38 | Device risk

Install on the released v0.37 console using the Ubuntu desktop account. The script checks the current files, runs 11 tests, backs up affected files under /home/ubuntu/netguard/.netguard-before38, updates frontend/console31 and restarts the user console and API. Sign back in after installation. No new system service or database migrations are required.

```bash
cd /home/ubuntu/netguard
source .venv/bin/activate
python -m zipfile -e ~/Downloads/NetGuard-Risk-v0.38.zip .
python risk38/install.py
```

Open http://127.0.0.1:8088/ as Super Admin or Analyst and select Security > Device risk. Allow about 15 seconds for both feeds. If the last student activity was over an hour ago, run bash zeek37/manage.sh test and wait for a fresh ICMP record. A normal ping adds no points. Use Preview example to see a simulated 80/100 Critical result, then Back to live data. The example never writes to the database or operates the firewall.

## Interpretation

The read-only /risk endpoint calculates an investigation priority from events originating at 10.77.20.10 over the last hour. It refreshes while the page is open. The score is computed on demand and leaves devices.risk_score untouched. Events addressed to the student by other hosts are excluded. Coverage is limited to this single sensor link. Attribution uses the current inventory IP, which does not prove the identity of a device at an earlier time. Missing or duplicate inventory matches, stale sensor heartbeats and an empty observation window produce Unscored. A fresh collector heartbeat does not guarantee complete capture. The underlying collectors have bounded histories.

- Each distinct Suricata signature ID counts once using the highest severity observed. Severity 1 adds 45 points, 2 adds 25 and 3 adds 10. The cap is 70. SID 1000036 and flagged tests are excluded.
- Count distinct destination ports with Zeek TCP states S0 or REJ within the busiest rolling five minutes. Five ports add 10 points and ten add 25.
- Count distinct names with DNS NXDOMAIN in the busiest rolling five minutes. Ten add 10 points and twenty add 20. Each behaviour contributes only the highest applicable tier.
- Total capped at 100. Low 0–25, Medium 26–50, High 51–75, Critical 76–100.

These are illustrative lab thresholds. Failed connections may reflect normal firewall policy. DNS failures may come from typing mistakes. A score is neither a probability nor proof of compromise. Review original records before acting. The Super Admin review button only opens the existing quarantine page.

## Rollback

```bash
cd /home/ubuntu/netguard
.venv/bin/python risk38/install.py --rollback
```

This restores v0.37 console files and preserves telemetry history and firewall settings.
