
import socket
import argparse

from backend.db import get_connection
from backend.modules.endpoint_resolver import (
    resolve_endpoint,
    LAB_ENDPOINTS
)


def verify_registration(conn, mac_address):

    with conn.cursor() as cursor:

        cursor.execute("""
            SELECT id, device_name, role,
                   authorization_status
            FROM devices
            WHERE mac_address = %s;
        """, (mac_address,))

        return cursor.fetchone()


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--bind",
        required=True,
        choices=[
            endpoint["gateway"]
            for endpoint in LAB_ENDPOINTS.values()
        ]
    )

    args = parser.parse_args()

    print("=" * 60)
    print("NETGUARD - ENDPOINT SERVER v0.15")
    print("=" * 60)

    with get_connection() as conn:

        with socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM
        ) as server:

            server.setsockopt(
                socket.SOL_SOCKET,
                socket.SO_REUSEADDR,
                1
            )

            server.bind((args.bind, 8085))
            server.listen(1)
            server.settimeout(120)

            print(f"Listening on {args.bind}:8085")
            print("Waiting for laboratory endpoint...")

            client, address = server.accept()

            with client:

                source_ip = address[0]

                print(f"\nSource IP: {source_ip}")

                try:

                    endpoint = resolve_endpoint(source_ip)

                    if endpoint["gateway"] != args.bind:
                        raise ValueError(
                            "Endpoint interface mismatch"
                        )

                    print("\nAUTOMATIC ENDPOINT DETECTION")
                    print("-" * 60)

                    print(f"IP: {endpoint['ip_address']}")
                    print(f"MAC: {endpoint['mac_address']}")
                    print(f"Interface: {endpoint['interface']}")

                    device = verify_registration(
                        conn,
                        endpoint["mac_address"]
                    )

                    if device:

                        print("\nDATABASE VERIFICATION")
                        print(f"Device ID: {device[0]}")
                        print(f"Name: {device[1] or 'Unnamed'}")
                        print(f"Role: {device[2]}")
                        print(f"Approval: {device[3]}")

                    else:

                        print("Device is not registered.")

                    client.sendall(
                        b"Endpoint verification completed.\n"
                    )

                except ValueError as error:

                    print(f"Verification failed: {error}")

                    client.sendall(
                        b"Endpoint verification failed.\n"
                    )


if __name__ == "__main__":

    try:
        main()

    except KeyboardInterrupt:
        print("\nServer stopped.")

    except TimeoutError:
        print("No endpoint connected within timeout.")
