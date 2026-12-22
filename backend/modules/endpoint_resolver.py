
import json
import subprocess
import re


LAB_ENDPOINTS = {

    "10.77.10.10": {
        "interface": "ng-staff-host",
        "gateway": "10.77.10.1"
    },

    "10.77.20.10": {
        "interface": "ng-stu-host",
        "gateway": "10.77.20.1"
    },

    "10.77.30.10": {
        "interface": "ng-guest-host",
        "gateway": "10.77.30.1"
    },

    "10.77.40.10": {
        "interface": "ng-unk-host",
        "gateway": "10.77.40.1"
    }
}


def resolve_endpoint(source_ip):

    endpoint = LAB_ENDPOINTS.get(source_ip)

    if not endpoint:
        raise ValueError("Source outside NetGuard laboratory")

    interface = endpoint["interface"]

    route = subprocess.run(
        ["ip", "-j", "route", "get", source_ip],
        capture_output=True,
        text=True,
        check=True,
        timeout=5
    )

    routes = json.loads(route.stdout)

    if not routes:
        raise ValueError("No route to endpoint")

    if routes[0].get("dev") != interface:
        raise ValueError("Unexpected network interface")

    result = subprocess.run(
        [
            "ip", "-j", "neigh", "show",
            "to", source_ip,
            "dev", interface
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=5
    )

    neighbors = json.loads(result.stdout)

    for neighbor in neighbors:

        mac = neighbor.get("lladdr", "").lower()

        state = neighbor.get("state", [])

        if isinstance(state, str):
            state = [state]

        if set(state) & {"FAILED", "INCOMPLETE"}:
            continue

        if re.fullmatch(
            r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}",
            mac
        ):

            return {
                "ip_address": source_ip,
                "mac_address": mac,
                "interface": interface,
                "gateway": endpoint["gateway"],
                "neighbor_state": state
            }

    raise ValueError("Endpoint MAC could not be resolved")
