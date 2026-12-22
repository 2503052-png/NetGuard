
import ssl
import json
import argparse

from pathlib import Path
from getpass import getpass
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError


ROOT = Path(__file__).resolve().parents[1]

parser = argparse.ArgumentParser()

parser.add_argument(
    "gateway",
    choices=[
        "10.77.10.1",
        "10.77.20.1",
        "10.77.30.1",
        "10.77.40.1"
    ]
)

args = parser.parse_args()

print("=" * 50)
print("       NETGUARD NAC - USER LOGIN")
print("=" * 50)

username = input("Username: ").strip()
password = getpass("Password: ")

data = json.dumps({
    "username": username,
    "password": password
}).encode()

context = ssl.create_default_context(
    cafile=str(ROOT / "config/tls/server.crt")
)

request = Request(
    f"https://{args.gateway}:8085/login",
    data=data,
    headers={"Content-Type": "application/json"},
    method="POST"
)

try:

    with urlopen(
        request,
        context=context,
        timeout=30
    ) as response:

        result = json.loads(response.read())

except HTTPError as error:

    result = json.loads(error.read())

except URLError as error:

    print(f"Connection failed: {error.reason}")
    raise SystemExit(1)

print("\nLOGIN RESULT")
print("-" * 50)

print(f"Authenticated: {result['authenticated']}")
print(f"Decision: {result['decision']}")
print(f"Reason: {result['reason']}")
