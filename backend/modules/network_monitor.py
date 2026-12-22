
import psutil
import socket


def get_network_interfaces():

    interfaces = psutil.net_if_addrs()
    stats = psutil.net_if_stats()

    results = []

    for name, addresses in interfaces.items():

        interface = {
            "name": name,
            "status": "UP" if stats[name].isup else "DOWN",
            "ipv4": [],
            "ipv6": [],
            "mac": None
        }

        for address in addresses:

            if address.family == socket.AF_INET:
                interface["ipv4"].append(address.address)

            elif address.family == socket.AF_INET6:
                interface["ipv6"].append(address.address)

            elif address.family == psutil.AF_LINK:
                interface["mac"] = address.address

        results.append(interface)

    return results


def display_interfaces():

    print("=" * 50)
    print("       NETGUARD - NETWORK MONITOR v0.1")
    print("=" * 50)

    interfaces = get_network_interfaces()

    for interface in interfaces:

        print(f"\nInterface : {interface['name']}")
        print(f"Status    : {interface['status']}")
        print(f"IPv4      : {', '.join(interface['ipv4']) or 'N/A'}")
        print(f"IPv6      : {', '.join(interface['ipv6']) or 'N/A'}")
        print(f"MAC       : {interface['mac'] or 'N/A'}")
        print("-" * 50)

    print(f"\nTotal interfaces: {len(interfaces)}")


if __name__ == "__main__":
    display_interfaces()
