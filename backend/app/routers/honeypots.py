from fastapi import APIRouter, HTTPException, Depends
from typing import Optional
from app.database import get_db_connection
from app.schemas import HoneypotControlRequest
from app.services.auth import get_optional_user
import json
from datetime import datetime

router = APIRouter(prefix="/api/honeypots", tags=["Honeypots"])

@router.get("")
def get_honeypots():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM honeypots")
    rows = cursor.fetchall()
    conn.close()

    honeypots = []
    for r in rows:
        honeypots.append({
            "id": r["id"],
            "name": r["name"],
            "service_type": r["service_type"],
            "container_status": r["container_status"],
            "port": r["port"],
            "active_sessions": r["active_sessions"],
            "total_events": r["total_events"],
            "last_activity": r["last_activity"],
            "health_status": r["health_status"],
            "configuration": json.loads(r["configuration"] or "{}"),
            "recent_logs": json.loads(r["recent_logs"] or "[]"),
        })
    return {"honeypots": honeypots}

@router.post("/{honeypot_id}/control")
def control_honeypot(
    honeypot_id: str, 
    req: HoneypotControlRequest,
    current_user: Optional[dict] = Depends(get_optional_user)
):
    if not current_user:
        raise HTTPException(status_code=401, detail="Authentication required to modify decoy lifecycle.")
    if current_user.get("role") not in ["admin", "analyst"]:
        raise HTTPException(status_code=403, detail=f"Role '{current_user.get('role')}' unauthorized to control honeypot state.")

    conn = get_db_connection()
    cursor = conn.cursor()

    action = req.action.lower()
    new_status = "running" if action in ["start", "restart"] else "stopped"
    health_status = "healthy" if action in ["start", "restart"] else "warning"

    cursor.execute(
        "UPDATE honeypots SET container_status = ?, health_status = ? WHERE id = ?",
        (new_status, health_status, honeypot_id)
    )
    conn.commit()
    conn.close()

    return {
        "success": True,
        "message": f"Honeypot {honeypot_id} successfully transitioned to {new_status} state."
    }
