
import hashlib
import json

from backend.db import get_connection


def save_alert(cursor, source, alert_type, severity,
               description, identity, count, first, last):

    key_data = json.dumps([
        source,
        alert_type,
        identity
    ])

    key = hashlib.sha256(key_data.encode()).hexdigest()

    cursor.execute("""
        INSERT INTO security_alerts (
            dedup_key,
            source,
            alert_type,
            severity,
            description,
            observation_count,
            first_seen,
            last_seen
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)

        ON CONFLICT (dedup_key)

        DO UPDATE SET
            observation_count = GREATEST(
                security_alerts.observation_count,
                EXCLUDED.observation_count
            ),
            first_seen = LEAST(
                security_alerts.first_seen,
                EXCLUDED.first_seen
            ),
            last_seen = GREATEST(
                security_alerts.last_seen,
                EXCLUDED.last_seen
            );
    """, (
        key, source, alert_type, severity,
        description, count, first, last
    ))

    print(f"[{severity}] {alert_type}")
    print(f"Details: {description!r}")
    print(f"Observations: {count}")
    print("-" * 60)


def detect_authentication_threats(cursor):

    cursor.execute("""
        SELECT username,
               COUNT(*),
               MIN(event_time),
               MAX(event_time)
        FROM authentication_logs
        WHERE result = 'ACCESS_REJECT'
        AND event_time >= NOW() - INTERVAL '5 minutes'
        GROUP BY username
        HAVING COUNT(*) >= 3;
    """)

    records = cursor.fetchall()

    for username, count, first, last in records:

        bucket = int(last.timestamp()) // 600

        save_alert(
            cursor,
            "AUTHENTICATION",
            "REPEATED_AUTH_FAILURE",
            "MEDIUM",
            f"Repeated rejected logins for {username}",
            [username, bucket],
            count,
            first,
            last
        )

    return len(records)


def detect_file_threats(cursor):

    cursor.execute("""
        SELECT path,
               event_type,
               expected_hash,
               observed_hash,
               FLOOR(
                   EXTRACT(EPOCH FROM detected_at) / 600
               )::bigint AS bucket,
               COUNT(*),
               MIN(detected_at),
               MAX(detected_at)
        FROM file_integrity_events
        WHERE detected_at >= NOW() - INTERVAL '24 hours'
        GROUP BY path, event_type, expected_hash,
                 observed_hash, bucket;
    """)

    records = cursor.fetchall()

    for record in records:

        path, event, expected, observed, bucket, \
            count, first, last = record

        severity = (
            "LOW" if event == "UNREADABLE"
            else "MEDIUM"
        )

        save_alert(
            cursor,
            "FILE_INTEGRITY",
            f"FILE_{event}",
            severity,
            f"File integrity observation: {path}",
            [path, event, expected, observed, bucket],
            count,
            first,
            last
        )

    return len(records)


def detect_process_threats(cursor):

    cursor.execute("""
        SELECT process_name,
               COALESCE(process_user, 'Unknown'),
               COUNT(*),
               MIN(event_time),
               MAX(event_time)
        FROM process_events
        WHERE event_type = 'APPEARED'
        AND event_time >= NOW() - INTERVAL '5 minutes'
        GROUP BY process_name, process_user
        HAVING COUNT(*) >= 15;
    """)

    records = cursor.fetchall()

    for name, user, count, first, last in records:

        bucket = int(last.timestamp()) // 600

        save_alert(
            cursor,
            "PROCESS_MONITOR",
            "REPEATED_PROCESS_ACTIVITY",
            "LOW",
            f"Repeated appearances of {name} owned by {user}",
            [name, user, bucket],
            count,
            first,
            last
        )

    return len(records)


def main():

    print("=" * 60)
    print("NETGUARD - THREAT DETECTION ENGINE v0.22")
    print("=" * 60)

    with get_connection() as conn:

        with conn.cursor() as cursor:

            print("\nAnalyzing authentication events...")
            auth = detect_authentication_threats(cursor)

            print("\nAnalyzing file integrity events...")
            fim = detect_file_threats(cursor)

            print("\nAnalyzing process activity...")
            processes = detect_process_threats(cursor)

    print("\nTHREAT DETECTION SUMMARY")
    print("-" * 60)

    print(f"Authentication patterns: {auth}")
    print(f"File integrity patterns: {fim}")
    print(f"Process patterns       : {processes}")
    print(f"Total matched patterns : {auth + fim + processes}")

    print("\nSecurity alerts synchronized.")


if __name__ == "__main__":
    main()
