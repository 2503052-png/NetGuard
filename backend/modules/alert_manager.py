
import argparse
import os
import pwd

from backend.db import get_connection


def list_alerts(conn, status, severity):

    with conn.cursor() as cursor:

        cursor.execute("""
            SELECT id, alert_type, severity,
                   description, status,
                   observation_count
            FROM security_alerts
            WHERE (%s = 'ALL' OR status = %s)
            AND (%s = 'ALL' OR severity = %s)
            ORDER BY
                CASE severity
                    WHEN 'HIGH' THEN 1
                    WHEN 'MEDIUM' THEN 2
                    ELSE 3
                END,
                last_seen DESC
            LIMIT 50;
        """, (status, status, severity, severity))

        alerts = cursor.fetchall()

    print("\nNETGUARD SECURITY ALERTS")
    print("=" * 60)

    for alert in alerts:

        print(f"\nAlert ID    : {alert[0]}")
        print(f"Type        : {alert[1]}")
        print(f"Severity    : {alert[2]}")
        print(f"Description : {alert[3]!r}")
        print(f"Status      : {alert[4]}")
        print(f"Observations: {alert[5]}")
        print("-" * 60)

    print(f"\nAlerts displayed: {len(alerts)}")


def update_alert(conn, alert_id, action):

    transitions = {
        "ack": ("OPEN", "ACKNOWLEDGED"),
        "resolve": ("ACKNOWLEDGED", "RESOLVED")
    }

    expected, target = transitions[action]

    note = input("Investigation note: ").strip()

    if not note or len(note) > 500:
        print("Enter a note between 1 and 500 characters.")
        return

    operator = pwd.getpwuid(os.getuid()).pw_name

    with conn.transaction():

        with conn.cursor() as cursor:

            cursor.execute("""
                SELECT status
                FROM security_alerts
                WHERE id = %s
                FOR UPDATE;
            """, (alert_id,))

            record = cursor.fetchone()

            if not record:
                print("Alert not found.")
                return

            if record[0] != expected:

                print(f"Current status: {record[0]}")
                print(f"Required status: {expected}")
                return

            cursor.execute("""
                UPDATE security_alerts
                SET status = %s
                WHERE id = %s;
            """, (target, alert_id))

            cursor.execute("""
                INSERT INTO security_alert_actions (
                    alert_id,
                    operator_name,
                    previous_status,
                    new_status,
                    note
                )
                VALUES (%s, %s, %s, %s, %s);
            """, (
                alert_id,
                operator,
                expected,
                target,
                note
            ))

    print(f"Alert {alert_id}: {target}")
    print("Administrative action recorded.")


def show_history(conn, alert_id):

    with conn.cursor() as cursor:

        cursor.execute("""
            SELECT operator_name, previous_status,
                   new_status, note, action_time
            FROM security_alert_actions
            WHERE alert_id = %s
            ORDER BY action_time, id;
        """, (alert_id,))

        records = cursor.fetchall()

    print(f"\nHISTORY FOR ALERT #{alert_id}")

    for record in records:

        print("-" * 60)
        print(f"Operator: {record[0]}")
        print(f"Action  : {record[1]} -> {record[2]}")
        print(f"Note    : {record[3]!r}")
        print(f"Time    : {record[4]}")

    print(f"\nTotal actions: {len(records)}")


def show_summary(conn):

    with conn.cursor() as cursor:

        cursor.execute("""
            SELECT status, COUNT(*)
            FROM security_alerts
            GROUP BY status;
        """)

        records = dict(cursor.fetchall())

    print("\nNETGUARD ALERT SUMMARY")
    print("-" * 60)

    for status in ["OPEN", "ACKNOWLEDGED", "RESOLVED"]:

        print(f"{status:<15}: {records.get(status, 0)}")

    print(f"Total alerts   : {sum(records.values())}")


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "action",
        choices=[
            "list", "ack", "resolve",
            "history", "summary"
        ]
    )

    parser.add_argument(
        "id", type=int, nargs="?"
    )

    parser.add_argument(
        "--status",
        choices=[
            "ALL", "OPEN",
            "ACKNOWLEDGED", "RESOLVED"
        ],
        default="ALL"
    )

    parser.add_argument(
        "--severity",
        choices=["ALL", "LOW", "MEDIUM", "HIGH"],
        default="ALL"
    )

    args = parser.parse_args()

    if args.action in {"ack", "resolve", "history"}:

        if args.id is None or args.id <= 0:
            parser.error("A valid alert ID is required.")

    with get_connection() as conn:

        if args.action == "list":

            list_alerts(
                conn, args.status, args.severity
            )

        elif args.action in {"ack", "resolve"}:

            update_alert(conn, args.id, args.action)

        elif args.action == "history":

            show_history(conn, args.id)

        elif args.action == "summary":

            show_summary(conn)


if __name__ == "__main__":
    main()
