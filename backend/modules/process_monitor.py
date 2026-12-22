
import psutil
import time
import argparse

from datetime import datetime, timezone
from backend.db import get_connection


def get_processes():

    processes = {}

    psutil.process_iter.cache_clear()

    attributes = [
        "pid",
        "name",
        "username",
        "create_time",
        "memory_info"
    ]

    for process in psutil.process_iter(attributes):

        try:

            info = process.info

            if info["create_time"] is None:
                continue

            key = (
                info["pid"],
                info["create_time"]
            )

            processes[key] = info

        except (
            psutil.NoSuchProcess,
            psutil.AccessDenied,
            psutil.ZombieProcess
        ):
            continue

    return processes


def display_processes():

    processes = get_processes()

    records = sorted(
        processes.values(),
        key=lambda p: (
            p["memory_info"].rss
            if p["memory_info"] else 0
        ),
        reverse=True
    )

    print("\nNETGUARD PROCESS INVENTORY")
    print("-" * 75)

    print(
        f"{'PID':<8}"
        f"{'PROCESS':<25}"
        f"{'USER':<20}"
        f"{'MEMORY (MiB)':>15}"
    )

    print("-" * 75)

    for info in records[:25]:

        memory = (
            info["memory_info"].rss / 1048576
            if info["memory_info"] else None
        )

        memory_text = (
            f"{memory:.2f}"
            if memory is not None else "N/A"
        )

        print(
            f"{info['pid']:<8}"
            f"{(info['name'] or 'Unknown')[:24]:<25}"
            f"{(info['username'] or 'Unknown')[:19]:<20}"
            f"{memory_text:>15}"
        )

    print(f"\nTotal observed processes: {len(processes)}")
    print("Displaying up to 25 by memory usage.")


def watch_processes():

    with get_connection() as conn:

        previous = get_processes()

        print("\nNetGuard process monitoring started.")
        print(f"Initial processes: {len(previous)}")
        print("Press Ctrl+C to stop.\n")

        try:

            while True:

                time.sleep(2)

                current = get_processes()

                appeared = current.keys() - previous.keys()
                disappeared = previous.keys() - current.keys()

                events = []

                for key in appeared:
                    events.append(
                        (current[key], "APPEARED")
                    )

                for key in disappeared:
                    events.append(
                        (previous[key], "DISAPPEARED")
                    )

                if events:

                    with conn.transaction():

                        with conn.cursor() as cursor:

                            for info, event_type in events:

                                cursor.execute("""
                                    INSERT INTO process_events (
                                        pid,
                                        process_name,
                                        process_user,
                                        process_created_at,
                                        event_type
                                    )
                                    VALUES (%s, %s, %s, %s, %s);
                                """, (
                                    info["pid"],
                                    info["name"] or "Unknown",
                                    info["username"],
                                    datetime.fromtimestamp(
                                        info["create_time"],
                                        timezone.utc
                                    ),
                                    event_type
                                ))

                    for info, event_type in events:

                        print(
                            f"[{event_type}] "
                            f"PID={info['pid']} | "
                            f"Process={info['name']!r} | "
                            f"User={info['username']!r}"
                        )

                previous = current

        except KeyboardInterrupt:

            print("\nProcess monitoring stopped.")


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "action",
        choices=["list", "watch"]
    )

    args = parser.parse_args()

    print("=" * 60)
    print("NETGUARD - PROCESS MONITOR v0.21")
    print("=" * 60)

    if args.action == "list":
        display_processes()

    elif args.action == "watch":
        watch_processes()


if __name__ == "__main__":
    main()
