
import psutil
import socket


def format_address(address):

    if not address:
        return "N/A"

    return f"{address.ip}:{address.port}"


def get_connections():

    results = []

    connections = psutil.net_connections(kind="inet")

    for conn in connections:

        protocol = (
            "TCP" if conn.type == socket.SOCK_STREAM
            else "UDP"
        )

        process_name = "Unknown"

        if conn.pid is not None:

            try:
                process_name = psutil.Process(conn.pid).name()

            except (
                psutil.NoSuchProcess,
                psutil.AccessDenied,
                psutil.ZombieProcess
            ):
                pass

        results.append({
            "protocol": protocol,
            "local_address": format_address(conn.laddr),
            "remote_address": format_address(conn.raddr),
            "status": conn.status,
            "pid": conn.pid,
            "process": process_name
        })

    return results


def display_connections():

    print("=" * 60)
    print("     NETGUARD - CONNECTION MONITOR v0.3")
    print("=" * 60)

    connections = get_connections()

    for conn in connections:

        print(f"\nProtocol : {conn['protocol']}")
        print(f"Local    : {conn['local_address']}")
        print(f"Remote   : {conn['remote_address']}")
        print(f"Status   : {conn['status']}")
        print(f"PID      : {conn['pid']}")
        print(f"Process  : {conn['process']}")
        print("-" * 60)

    listening = sum(
        c["status"] == "LISTEN"
        for c in connections
    )

    established = sum(
        c["status"] == "ESTABLISHED"
        for c in connections
    )

    print("\nCONNECTION SUMMARY")
    print(f"Total sockets : {len(connections)}")
    print(f"Listening     : {listening}")
    print(f"Established   : {established}")


if __name__ == "__main__":
    display_connections()
