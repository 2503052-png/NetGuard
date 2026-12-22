
from backend.db import get_connection


VALID_ROLES = {
    "STAFF", "STUDENT", "GUEST"
}


def list_devices(conn):

    with conn.cursor() as cursor:

        cursor.execute("""
            SELECT id, host(ip_address),
                   device_name, role,
                   authorization_status
            FROM devices
            ORDER BY id;
        """)

        records = cursor.fetchall()

    print("\nNETGUARD DEVICE LIST")
    print("-" * 75)

    for device in records:

        print(
            f"ID: {device[0]} | "
            f"IP: {device[1]} | "
            f"Name: {device[2] or 'Unnamed'} | "
            f"Role: {device[3]} | "
            f"Approval: {device[4]}"
        )

    print("-" * 75)


def approve_device(conn):

    device_id = int(input("Enter device ID: "))

    name = input("Enter device name: ").strip()

    role = input(
        "Enter role (STAFF/STUDENT/GUEST): "
    ).strip().upper()

    if not name or len(name) > 100:
        print("Invalid device name.")
        return

    if role not in VALID_ROLES:
        print("Invalid role.")
        return

    with conn.cursor() as cursor:

        cursor.execute("""
            UPDATE devices
            SET device_name = %s,
                role = %s,
                authorization_status = 'APPROVED'
            WHERE id = %s;
        """, (name, role, device_id))

        updated = cursor.rowcount

    conn.commit()

    if updated:
        print("Device approved successfully.")
    else:
        print("Device ID not found.")


def reject_device(conn):

    device_id = int(input("Enter device ID: "))

    with conn.cursor() as cursor:

        cursor.execute("""
            UPDATE devices
            SET authorization_status = 'REJECTED',
                role = 'UNKNOWN'
            WHERE id = %s;
        """, (device_id,))

        updated = cursor.rowcount

    conn.commit()

    if updated:
        print("Device rejected successfully.")
    else:
        print("Device ID not found.")


def revoke_approval(conn):

    device_id = int(input("Enter device ID: "))

    with conn.cursor() as cursor:

        cursor.execute("""
            UPDATE devices
            SET authorization_status = 'PENDING',
                role = 'UNKNOWN'
            WHERE id = %s;
        """, (device_id,))

        updated = cursor.rowcount

    conn.commit()

    if updated:
        print("Device approval revoked.")
    else:
        print("Device ID not found.")


def main():

    with get_connection() as conn:

        while True:

            print("\n" + "=" * 55)
            print("   NETGUARD - DEVICE MANAGER v0.8")
            print("=" * 55)

            print("1. List Devices")
            print("2. Approve Device")
            print("3. Reject Device")
            print("4. Revoke Approval")
            print("0. Exit")

            choice = input(
                "Select an option: "
            ).strip()

            try:

                if choice == "1":
                    list_devices(conn)

                elif choice == "2":
                    approve_device(conn)

                elif choice == "3":
                    reject_device(conn)

                elif choice == "4":
                    revoke_approval(conn)

                elif choice == "0":
                    print("Device manager stopped.")
                    break

                else:
                    print("Invalid option.")

            except ValueError:
                print("Please enter a valid numeric ID.")

            except Exception:
                conn.rollback()
                raise


if __name__ == "__main__":

    try:
        main()

    except KeyboardInterrupt:
        print("\nDevice manager stopped.")
