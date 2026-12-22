
import subprocess
import json
from datetime import datetime, timezone


def discover_devices():

    result = subprocess.run(
        ["ip", "-j", "neigh", "show"],
        capture_output=True,
        text=True,
        check=True,
        timeout=10
    )

    neighbors = json.loads(result.stdout)

    devices = []

    for neighbor in neighbors:

        mac = neighbor.get("lladdr")

        if not mac:
            continue

        state = neighbor.get("state", ["UNKNOWN"])

        if isinstance(state, list):
            state = ", ".join(state)

        device = {
            "ip": neighbor.get("dst", "Unknown"),
            "mac": mac,
            "interface": neighbor.get("dev", "Unknown"),
            "state": state,
            "observed_at": datetime.now(
                timezone.utc
            ).isoformat()
        }

        devices.append(device)

    return devices


def display_devices():

    print("=" * 60)
    print("      NETGUARD - DEVICE DISCOVERY v0.5")
    print("=" * 60)

    devices = discover_devices()

    for number, device in enumerate(devices, start=1):

        print(f"\nDevice #{number}")
        print(f"IP Address : {device['ip']}")
        print(f"MAC Address: {device['mac']}")
        print(f"Interface  : {device['interface']}")
        print(f"State      : {device['state']}")
        print(f"Observed   : {device['observed_at']}")

        print("-" * 60)

    print(f"\nTotal discovered neighbors: {len(devices)}")


if __name__ == "__main__":

    try:
        display_devices()

    except (
        subprocess.SubprocessError,
        json.JSONDecodeError,
        OSError
    ) as error:

        print(f"Discovery error: {error}")
