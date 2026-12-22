from backend.modules.auth_logger import log_authentication
from pathlib import Path
from getpass import getpass
from datetime import datetime, timezone

from pyrad.client import Client, Timeout
from pyrad.dictionary import Dictionary
from pyrad import packet


PROJECT_ROOT = Path(__file__).resolve().parents[2]

DICTIONARY_PATH = (
    PROJECT_ROOT / "config" / "radius.dictionary"
)


def authenticate_user(username, password, secret):

    client = Client(
        server="127.0.0.1",
        authport=1812,
        secret=secret.encode(),
        dict=Dictionary(str(DICTIONARY_PATH)),
        timeout=3,
        retries=2
    )

    request = client.CreateAuthPacket(
        code=packet.AccessRequest
    )

    request["User-Name"] = username

    request["User-Password"] = request.PwCrypt(
        password
    )

    request["NAS-IP-Address"] = "127.0.0.1"
    request["NAS-Port"] = 0

    request.add_message_authenticator()

    result = {
        "username": username,
        "authenticated": False,
        "status": "ERROR",
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat()
    }

    try:

        reply = client.SendPacket(request)

        if reply.code == packet.AccessAccept:

            result["authenticated"] = True
            result["status"] = "ACCESS_ACCEPT"

        elif reply.code == packet.AccessReject:

            result["status"] = "ACCESS_REJECT"

        else:

            result["status"] = "UNEXPECTED_RESPONSE"

    except Timeout:

        result["status"] = "SERVER_TIMEOUT"

    except OSError:

        result["status"] = "CONNECTION_ERROR"

    return result


def main():

    print("=" * 60)
    print("     NETGUARD - AUTHENTICATION v0.11")
    print("=" * 60)

    username = input("Username: ").strip()
    password = getpass("Password: ")
    secret = getpass("RADIUS shared secret: ")

    if not username or not password or not secret:
        print("All fields are required.")
        return

    result = authenticate_user(
        username,
        password,
        secret
    )
    log_authentication(result)
    print("\nAUTHENTICATION RESULT")
    print("-" * 60)

    print(f"Username     : {result['username']}")
    print(f"Authenticated: {result['authenticated']}")
    print(f"Status       : {result['status']}")
    print(f"Timestamp    : {result['timestamp']}")

    print("-" * 60)

    if result["authenticated"]:

        print("User authentication successful.")

    else:

        print("Authentication not granted.")


if __name__ == "__main__":
    main()
