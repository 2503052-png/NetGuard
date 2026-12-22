
import hashlib
import argparse
import os
import stat

from pathlib import Path
from backend.db import get_connection


ROOT = Path(__file__).resolve().parents[2]

MONITORED_FILES = [
    "/etc/passwd",
    "/etc/hosts",
    "/etc/ssh/sshd_config",
    str(ROOT / "tests/fim_demo/important.txt")
]


def calculate_hash(path):

    digest = hashlib.sha256()

    fd = os.open(
        path,
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    )

    with os.fdopen(fd, "rb") as file:

        before = os.fstat(file.fileno())

        if not stat.S_ISREG(before.st_mode):
            raise OSError("Not a regular file")

        while block := file.read(65536):
            digest.update(block)

        after = os.fstat(file.fileno())

        if (
            before.st_size != after.st_size
            or before.st_mtime_ns != after.st_mtime_ns
            or before.st_ctime_ns != after.st_ctime_ns
        ):
            raise OSError("File changed during inspection")

    return digest.hexdigest()


def initialize_baseline():

    print("\nCreating trusted file baseline...")
    print("-" * 60)

    with get_connection() as conn:

        with conn.cursor() as cursor:

            for path in MONITORED_FILES:

                try:

                    file_hash = calculate_hash(path)

                    cursor.execute("""
                        INSERT INTO file_integrity_baseline
                            (path, sha256)
                        VALUES (%s, %s)
                        ON CONFLICT (path) DO NOTHING;
                    """, (path, file_hash))

                    if cursor.rowcount:
                        print(f"[BASELINE CREATED] {path}")
                    else:
                        print(f"[BASELINE EXISTS] {path}")

                except OSError as error:

                    print(f"[SKIPPED] {path}: {error}")

    print("\nBaseline initialization completed.")


def scan_files():

    print("\nScanning monitored files...")
    print("-" * 60)

    findings = 0

    with get_connection() as conn:

        with conn.cursor() as cursor:

            cursor.execute("""
                SELECT path, sha256
                FROM file_integrity_baseline
                ORDER BY path;
            """)

            records = cursor.fetchall()

            if not records:

                print("No baseline found. Run init first.")
                return

            for path, expected_hash in records:

                observed_hash = None

                try:

                    observed_hash = calculate_hash(path)

                    if observed_hash == expected_hash:

                        print(f"[UNCHANGED] {path}")
                        continue

                    event_type = "MODIFIED"

                except FileNotFoundError:

                    event_type = "MISSING"

                except OSError:

                    event_type = "UNREADABLE"

                findings += 1

                print(f"[{event_type}] {path}")

                cursor.execute("""
                    INSERT INTO file_integrity_events (
                        path,
                        event_type,
                        expected_hash,
                        observed_hash
                    )
                    VALUES (%s, %s, %s, %s);
                """, (
                    path,
                    event_type,
                    expected_hash,
                    observed_hash
                ))

    print("\nFIM SCAN SUMMARY")
    print("-" * 60)
    print(f"Files inspected : {len(records)}")
    print(f"Findings        : {findings}")

    if findings == 0:
        print("No integrity differences detected.")
    else:
        print("Integrity findings recorded.")


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "action",
        choices=["init", "scan"]
    )

    args = parser.parse_args()

    print("=" * 60)
    print("NETGUARD - FILE INTEGRITY MONITOR v0.20")
    print("=" * 60)

    if args.action == "init":
        initialize_baseline()

    elif args.action == "scan":
        scan_files()


if __name__ == "__main__":
    main()
