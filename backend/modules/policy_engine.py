
from backend.db import get_connection
from backend.modules.authentication import authenticate_user
from backend.modules.auth_logger import log_authentication
from getpass import getpass


def evaluate_policy(conn, auth_result, mac_address):

    if (
        not auth_result["authenticated"]
        or auth_result["status"] != "ACCESS_ACCEPT"
    ):
        return "BLOCK", "Authentication failed"

    username = auth_result["username"]

    with conn.cursor() as cursor:

        cursor.execute("""
            SELECT id, role, enabled
            FROM network_users
            WHERE username = %s;
        """, (username,))

        user = cursor.fetchone()

        if not user:
            return "BLOCK", "User not registered"

        if not user[2]:
            return "BLOCK", "User account disabled"

        cursor.execute("""
            SELECT id, role, authorization_status
            FROM devices
            WHERE mac_address = %s;
        """, (mac_address,))

        device = cursor.fetchone()

        if not device:
            return "QUARANTINE", "Unknown device"

        if device[2] == "REJECTED":
            return "BLOCK", "Device rejected"

        if device[2] != "APPROVED":
            return "QUARANTINE", "Device not approved"

        cursor.execute("""
            SELECT 1
            FROM user_device_bindings
            WHERE user_id = %s
            AND device_id = %s;
        """, (user[0], device[0]))

        binding = cursor.fetchone()

        if not binding:
            return "BLOCK", "User-device binding mismatch"

        if user[1] != device[1]:
            return "BLOCK", "Role mismatch"

        role = user[1]

        if role == "STAFF":
            return "ALLOW", "Approved staff access"

        if role == "STUDENT":
            return "RESTRICT", "Student access policy"

        if role == "GUEST":
            return "RESTRICT", "Guest access policy"

    return "BLOCK", "No matching policy"


def main():

    print("=" * 60)
    print("     NETGUARD - POLICY ENGINE v0.14")
    print("=" * 60)

    username = input("Username: ").strip()
    password = getpass("Password: ")
    secret = getpass("RADIUS shared secret: ")

    mac_address = input(
        "Test device MAC address: "
    ).strip().lower()

    auth_result = authenticate_user(
        username,
        password,
        secret
    )

    log_authentication(auth_result)

    with get_connection() as conn:

        decision, reason = evaluate_policy(
            conn,
            auth_result,
            mac_address
        )

    print("\nPOLICY EVALUATION RESULT")
    print("-" * 60)

    print(f"Username       : {username}")
    print(f"Device MAC     : {mac_address}")
    print(f"Authentication : {auth_result['status']}")
    print(f"Decision       : {decision}")
    print(f"Reason         : {reason}")

    print("-" * 60)


if __name__ == "__main__":
    main()
