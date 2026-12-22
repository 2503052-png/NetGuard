from backend.modules.enforcement import enforce_policy
import ssl
import json
import argparse

from pathlib import Path
from getpass import getpass
from http.server import HTTPServer, BaseHTTPRequestHandler

from backend.db import get_connection

from backend.modules.endpoint_resolver import (
    resolve_endpoint,
    LAB_ENDPOINTS
)

from backend.modules.authentication import authenticate_user
from backend.modules.policy_engine import evaluate_policy


ROOT = Path(__file__).resolve().parents[2]


class LoginHandler(BaseHTTPRequestHandler):

    def respond(self, status, data):

        body = json.dumps(data).encode()

        self.send_response(status)
        self.send_header(
            "Content-Type", "application/json"
        )
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


    def do_POST(self):

        if self.path != "/login":

            self.respond(404, {"error": "Not found"})
            return

        try:

            self.connection.settimeout(10)

            length = int(
                self.headers.get("Content-Length", "0")
            )

            if not 0 < length <= 4096:
                raise ValueError("Invalid request size")

            data = json.loads(
                self.rfile.read(length)
            )

            username = data["username"]
            password = data["password"]

            if not isinstance(username, str):
                raise ValueError("Invalid username")

            if not isinstance(password, str):
                raise ValueError("Invalid password")

            if not username or len(username) > 255:
                raise ValueError("Invalid username")

            if not password or len(password.encode()) > 128:
                raise ValueError("Invalid password")

            source_ip = self.client_address[0]

            endpoint = resolve_endpoint(source_ip)

            if endpoint["gateway"] != self.server.server_address[0]:
                raise ValueError("Endpoint mismatch")

            mac_address = endpoint["mac_address"]

            result = authenticate_user(
                username,
                password,
                self.server.radius_secret
            )

            conn = self.server.db

            with conn.transaction():

                with conn.cursor() as cursor:

                    cursor.execute("""
                        INSERT INTO authentication_logs (
                            username,
                            authenticated,
                            result,
                            event_time
                        )
                        VALUES (%s, %s, %s, %s);
                    """, (
                        result["username"],
                        result["authenticated"],
                        result["status"],
                        result["timestamp"]
                    ))

                    decision, reason = evaluate_policy(
                    conn,
                    result,
                    mac_address
                )

                with conn.cursor() as cursor:

                    cursor.execute("""
                        SELECT role
                        FROM devices
                        WHERE mac_address = %s
                        AND host(ip_address) = %s;
                    """, (mac_address, source_ip))

                    device = cursor.fetchone()

                role = device[0] if device else None

            decision, reason = enforce_policy(
                endpoint,
                decision,
                reason,
                role
            )

            print("\nNETGUARD AUTOMATIC LOGIN")
            print("-" * 50)
            print(f"Username: {username!r}")
            print(f"Source IP: {source_ip}")
            print(f"MAC: {mac_address}")
            print(f"Interface: {endpoint['interface']}")
            print(f"Authentication: {result['status']}")
            print(f"Decision: {decision}")
            print(f"Reason: {reason}")

            self.respond(200, {
                "authenticated": result["authenticated"],
                "decision": decision,
                "reason": reason
            })

        except Exception as error:

            print("Login error:", type(error).__name__)

            self.respond(403, {
                "authenticated": False,
                "decision": "BLOCK",
                "reason": "Request or verification failed"
            })


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--bind",
        required=True,
        choices=[
            e["gateway"]
            for e in LAB_ENDPOINTS.values()
        ]
    )

    args = parser.parse_args()

    print("NETGUARD LOGIN SERVER v0.16")

    secret = getpass("RADIUS shared secret: ")

    with get_connection() as conn:

        with HTTPServer(
            (args.bind, 8085),
            LoginHandler
        ) as server:

            server.radius_secret = secret
            server.db = conn

            context = ssl.SSLContext(
                ssl.PROTOCOL_TLS_SERVER
            )

            context.minimum_version = ssl.TLSVersion.TLSv1_2

            context.load_cert_chain(
                str(ROOT / "config/tls/server.crt"),
                str(ROOT / "config/tls/server.key")
            )

            server.socket = context.wrap_socket(
                server.socket,
                server_side=True
            )

            print(
                f"Listening on https://{args.bind}:8085"
            )

            server.serve_forever()


if __name__ == "__main__":

    try:
        main()

    except KeyboardInterrupt:
        print("\nNetGuard login server stopped.")
