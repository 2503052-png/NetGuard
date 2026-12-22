
import secrets
import uvicorn
import psutil

from getpass import getpass

from fastapi import (
    FastAPI,
    APIRouter,
    Depends,
    HTTPException
)

from fastapi.security import HTTPBearer
from psycopg.rows import dict_row

from backend.db import get_connection
from backend.modules.network_monitor import (
    get_network_interfaces
)


def create_app(db_password, admin_token):

    app = FastAPI(
        title="NetGuard NAC API",
        description="NetGuard Network Security Platform",
        version="0.24"
    )

    bearer = HTTPBearer(auto_error=False)

    def require_admin(credentials=Depends(bearer)):

        if credentials is None or not secrets.compare_digest(
            credentials.credentials.encode(),
            admin_token.encode()
        ):

            raise HTTPException(
                status_code=401,
                detail="Administrator token required",
                headers={"WWW-Authenticate": "Bearer"}
            )

    router = APIRouter(
        prefix="/api",
        dependencies=[Depends(require_admin)]
    )

    def query(sql):

        with get_connection(db_password) as conn:

            with conn.cursor(row_factory=dict_row) as cursor:

                cursor.execute(sql)

                return cursor.fetchall()

    @app.get("/health")
    def health():

        return {
            "application": "NetGuard",
            "status": "running",
            "version": "0.24"
        }

    @router.get("/overview")
    def overview():

        records = query("""
            SELECT
                (SELECT COUNT(*) FROM devices)
                    AS total_devices,

                (SELECT COUNT(*) FROM devices
                 WHERE authorization_status = 'APPROVED')
                    AS approved_devices,

                (SELECT COUNT(*) FROM devices
                 WHERE authorization_status = 'REJECTED')
                    AS rejected_devices,

                (SELECT COUNT(*) FROM security_alerts
                 WHERE status = 'OPEN')
                    AS open_alerts,

                (SELECT COUNT(*) FROM authentication_logs)
                    AS authentication_attempts,

                (SELECT COUNT(*) FROM file_integrity_events)
                    AS integrity_events;
        """)

        return records[0]

    @router.get("/devices")
    def devices():

        return query("""
            SELECT id,
                   host(ip_address) AS ip_address,
                   mac_address::text AS mac_address,
                   device_name,
                   role,
                   authorization_status,
                   status,
                   first_seen,
                   last_seen,
                   risk_score
            FROM devices
            ORDER BY id;
        """)

    @router.get("/alerts")
    def alerts():

        return query("""
            SELECT id, source, alert_type,
                   severity, description,
                   observation_count,
                   first_seen, last_seen,
                   status
            FROM security_alerts
            ORDER BY last_seen DESC
            LIMIT 50;
        """)

    @router.get("/authentication")
    def authentication():

        return query("""
            SELECT id, username, authenticated,
                   result, event_time
            FROM authentication_logs
            ORDER BY event_time DESC
            LIMIT 50;
        """)

    @router.get("/file-integrity")
    def file_integrity():

        return query("""
            SELECT id, path, event_type,
                   detected_at
            FROM file_integrity_events
            ORDER BY detected_at DESC
            LIMIT 50;
        """)

    @router.get("/network")
    def network():

        counters = psutil.net_io_counters(pernic=True)

        return {
            "interfaces": get_network_interfaces(),
            "traffic": {
                name: values._asdict()
                for name, values in counters.items()
            }
        }

    @router.get("/system")
    def system():

        memory = psutil.virtual_memory()
        disk = psutil.disk_usage("/")

        return {
            "cpu_percent": psutil.cpu_percent(interval=0.2),
            "memory_percent": memory.percent,
            "memory_total": memory.total,
            "memory_used": memory.used,
            "disk_percent": disk.percent,
            "process_count": len(psutil.pids()),
            "boot_time": psutil.boot_time()
        }

    app.include_router(router)

    return app


def main():

    print("=" * 60)
    print("NETGUARD NAC - API SERVER v0.24")
    print("=" * 60)

    db_password = getpass(
        "NetGuard database password: "
    )

    with get_connection(db_password) as conn:

        with conn.cursor() as cursor:

            cursor.execute("SELECT 1;")

    admin_token = secrets.token_urlsafe(32)

    print("\nDatabase connection verified.")

    print("\nTemporary administrator token:")
    print(admin_token)

    print("\nKeep this token private.")
    print("API documentation: http://127.0.0.1:8000/docs")

    app = create_app(db_password, admin_token)

    uvicorn.run(
        app,
        host="127.0.0.1",
        port=8000,
        proxy_headers=False
    )


if __name__ == "__main__":
    main()

