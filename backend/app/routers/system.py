from fastapi import APIRouter
from app.database import get_db_connection

router = APIRouter(prefix="/api/system", tags=["System Health"])

@router.get("/health")
def get_system_health():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) FROM honeypots WHERE container_status = 'running'")
    active_hp = cursor.fetchone()[0]
    conn.close()

    return {
        "cpu_percent": 24,
        "memory_percent": 42,
        "disk_percent": 36,
        "db_status": "connected",
        "ingestion_rate_eps": 145,
        "active_honeypots_count": active_hp,
        "uptime_seconds": 86400
    }
