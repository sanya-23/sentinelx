from fastapi import APIRouter, Query
from typing import Optional
from app.database import get_db_connection

router = APIRouter(prefix="/api/events", tags=["Events"])

@router.get("")
def get_events(
    severity: Optional[str] = None,
    honeypot: Optional[str] = None,
    service: Optional[str] = None,
    collection_tier: Optional[str] = None,
    query: Optional[str] = None,
    limit: int = 50,
    offset: int = 0
):
    conn = get_db_connection()
    cursor = conn.cursor()

    conditions = []
    params = []

    if severity and severity != "all":
        conditions.append("severity = ?")
        params.append(severity)
    if honeypot and honeypot != "all":
        conditions.append("targeted_honeypot LIKE ?")
        params.append(f"%{honeypot}%")
    if service and service != "all":
        conditions.append("service = ?")
        params.append(service)
    if collection_tier and collection_tier != "all":
        conditions.append("collection_tier = ?")
        params.append(collection_tier)
    if query:
        conditions.append("(source_ip LIKE ? OR targeted_honeypot LIKE ? OR event_type LIKE ? OR session_id LIKE ?)")
        params.extend([f"%{query}%", f"%{query}%", f"%{query}%", f"%{query}%"])

    where_clause = (" WHERE " + " AND ".join(conditions)) if conditions else ""

    count_query = "SELECT COUNT(*) FROM events" + where_clause
    cursor.execute(count_query, params)
    total = cursor.fetchone()[0]

    select_query = "SELECT * FROM events" + where_clause + " ORDER BY timestamp DESC LIMIT ? OFFSET ?"
    cursor.execute(select_query, params + [limit, offset])
    rows = cursor.fetchall()

    events = [dict(row) for row in rows]
    conn.close()

    return {"events": events, "total": total}

@router.get("/{event_id}")
def get_event_detail(event_id: str):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM events WHERE id = ?", (event_id,))
    row = cursor.fetchone()
    conn.close()
    if not row:
        return {"error": "Event not found"}
    return dict(row)
