
from backend.db import get_connection
from backend.modules.active_discovery import active_discovery


def update_inventory():

    print("=" * 60)
    print("     NETGUARD - DEVICE INVENTORY v0.7")
    print("=" * 60)

    print("Discovering laboratory devices...")

    devices = active_discovery()

    saved = 0

    with get_connection() as conn:

        with conn.cursor() as cursor:

            for device in devices:

                if not device["mac"]:
                    continue

                cursor.execute("""
                    INSERT INTO devices (
                        mac_address,
                        ip_address,
                        status,
                        first_seen,
                        last_seen
                    )
                    VALUES (%s, %s, %s, %s, %s)

                    ON CONFLICT (mac_address)

                    DO UPDATE SET
                        ip_address = EXCLUDED.ip_address,
                        status = EXCLUDED.status,
                        last_seen = EXCLUDED.last_seen;
                """, (
                    device["mac"],
                    device["ip"],
                    "ONLINE",
                    device["observed_at"],
                    device["observed_at"]
                ))

                saved += 1

                print(
                    f"Device synchronized: {device['ip']}"
                )

            cursor.execute("""
                SELECT
                    id,
                    host(ip_address),
                    mac_address,
                    role,
                    authorization_status,
                    status
                FROM devices
                ORDER BY id;
            """)

            records = cursor.fetchall()

    print(f"\nDevices synchronized: {saved}")

    print("\nNETGUARD DEVICE INVENTORY")
    print("-" * 60)

    for record in records:

        print(f"\nDevice ID    : {record[0]}")
        print(f"IP Address   : {record[1]}")
        print(f"MAC Address  : {record[2]}")
        print(f"Role         : {record[3]}")
        print(f"Authorization: {record[4]}")
        print(f"Status       : {record[5]}")
        print("-" * 60)

    print(f"\nTotal stored devices: {len(records)}")


if __name__ == "__main__":
    update_inventory()
