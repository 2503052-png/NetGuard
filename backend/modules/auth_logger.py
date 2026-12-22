
from backend.db import get_connection


def log_authentication(result):

    with get_connection() as conn:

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

    print("Authentication event saved.")


def display_authentication_logs():

    with get_connection() as conn:

        with conn.cursor() as cursor:

            cursor.execute("""
                SELECT id, username,
                       authenticated, result,
                       event_time
                FROM authentication_logs
                ORDER BY event_time DESC, id DESC
                LIMIT 50;
            """)

            records = cursor.fetchall()

    print("\nNETGUARD AUTHENTICATION HISTORY")
    print("=" * 60)

    for record in records:

        print(f"\nEvent ID      : {record[0]}")
        print(f"Username      : {record[1]}")
        print(f"Authenticated : {record[2]}")
        print(f"Result        : {record[3]}")
        print(f"Time          : {record[4]}")
        print("-" * 60)

    print(f"\nEvents displayed: {len(records)}")


if __name__ == "__main__":
    display_authentication_logs()
