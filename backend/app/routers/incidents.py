from fastapi import APIRouter, HTTPException, Depends
from typing import Optional
from app.database import get_db_connection
from app.schemas import ContainmentRequest
from app.services.auth import get_optional_user
import json
from datetime import datetime, timezone

router = APIRouter(prefix="/api/incidents", tags=["Incident Response"])

@router.get("")
def get_incidents():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM incidents ORDER BY created_at DESC")
    rows = cursor.fetchall()
    conn.close()

    incidents = []
    for r in rows:
        incidents.append({
            "id": r["id"],
            "incident_number": r["incident_number"],
            "title": r["title"],
            "severity": r["severity"],
            "status": r["status"],
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
            "source_ip": r["source_ip"],
            "affected_honeypot": r["affected_honeypot"],
            "service": r["service"],
            "description": r["description"],
            "detection_explanation": r["detection_explanation"],
            "recommended_actions": json.loads(r["recommended_actions"] or "[]"),
            "containment_history": json.loads(r["containment_history"] or "[]"),
            "evidence": json.loads(r["evidence"] or "[]"),
        })
    return {"incidents": incidents}

@router.get("/{incident_id}")
def get_incident_detail(incident_id: str):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,))
    r = cursor.fetchone()
    conn.close()
    if not r:
        raise HTTPException(status_code=404, detail="Incident not found")
    return {
        "id": r["id"],
        "incident_number": r["incident_number"],
        "title": r["title"],
        "severity": r["severity"],
        "status": r["status"],
        "created_at": r["created_at"],
        "updated_at": r["updated_at"],
        "source_ip": r["source_ip"],
        "affected_honeypot": r["affected_honeypot"],
        "service": r["service"],
        "description": r["description"],
        "detection_explanation": r["detection_explanation"],
        "recommended_actions": json.loads(r["recommended_actions"] or "[]"),
        "containment_history": json.loads(r["containment_history"] or "[]"),
        "evidence": json.loads(r["evidence"] or "[]"),
    }

@router.post("/{incident_id}/contain")
def execute_containment(
    incident_id: str, 
    req: ContainmentRequest,
    current_user: Optional[dict] = Depends(get_optional_user)
):
    if not current_user:
        raise HTTPException(
            status_code=401, 
            detail="Authentication required: Missing or invalid Authorization Bearer token."
        )

    if current_user.get("role") != "admin":
        raise HTTPException(
            status_code=403, 
            detail=f"Access denied: User role '{current_user.get('role')}' is not authorized to execute disruptive containment. Requires 'admin' role."
        )

    if not req.admin_approved:
        raise HTTPException(
            status_code=403, 
            detail="Administrator confirmation signature required for disruptive action."
        )

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,))
    r = cursor.fetchone()
    if not r:
        conn.close()
        raise HTTPException(status_code=404, detail="Incident not found")

    containment_history = json.loads(r["containment_history"] or "[]")
    admin_signature = f"{current_user.get('full_name', 'SecOps Admin')} (@{current_user.get('username')})"
    containment_history.append({
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        "action": f"Disruptive Containment: {req.action.replace('_', ' ').title()}",
        "status": "EXECUTED & VERIFIED",
        "admin": admin_signature
    })

    cursor.execute(
        "UPDATE incidents SET status = 'contained', containment_history = ?, updated_at = ? WHERE id = ?",
        (json.dumps(containment_history), datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"), incident_id)
    )
    conn.commit()
    conn.close()

    return {
        "success": True,
        "incident_id": incident_id,
        "action": req.action,
        "status": "contained",
        "message": f"Containment action {req.action} successfully authorized and applied."
    }
