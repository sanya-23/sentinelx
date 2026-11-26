from fastapi import APIRouter
from app.database import get_db_connection
import json

router = APIRouter(prefix="/api/attackers", tags=["Attacker Profiling"])

@router.get("")
def get_attackers():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM attacker_profiles ORDER BY risk_score DESC")
    rows = cursor.fetchall()
    conn.close()

    profiles = []
    for r in rows:
        profiles.append({
            "id": r["id"],
            "ip": r["ip"],
            "country": r["country"],
            "city": r["city"],
            "first_seen": r["first_seen"],
            "last_seen": r["last_seen"],
            "risk_score": r["risk_score"],
            "threat_level": r["threat_level"],
            "services_targeted": json.loads(r["services_targeted"] or "[]"),
            "attempted_credentials": json.loads(r["attempted_credentials"] or "[]"),
            "commands_observed": json.loads(r["commands_observed"] or "[]"),
            "suspicious_requests": json.loads(r["suspicious_requests"] or "[]"),
            "behavioral_patterns": json.loads(r["behavioral_patterns"] or "[]"),
            "mitre_techniques": json.loads(r["mitre_techniques"] or "[]"),
            "session_count": r["session_count"],
            "asn": r["asn"],
            "reputation": r["reputation"],
        })
    return {"profiles": profiles}

@router.get("/{profile_id}")
def get_attacker_profile(profile_id: str):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM attacker_profiles WHERE id = ? OR ip = ?", (profile_id, profile_id))
    r = cursor.fetchone()
    conn.close()
    if not r:
        return {"error": "Profile not found"}
    return {
        "id": r["id"],
        "ip": r["ip"],
        "country": r["country"],
        "city": r["city"],
        "first_seen": r["first_seen"],
        "last_seen": r["last_seen"],
        "risk_score": r["risk_score"],
        "threat_level": r["threat_level"],
        "services_targeted": json.loads(r["services_targeted"] or "[]"),
        "attempted_credentials": json.loads(r["attempted_credentials"] or "[]"),
        "commands_observed": json.loads(r["commands_observed"] or "[]"),
        "suspicious_requests": json.loads(r["suspicious_requests"] or "[]"),
        "behavioral_patterns": json.loads(r["behavioral_patterns"] or "[]"),
        "mitre_techniques": json.loads(r["mitre_techniques"] or "[]"),
        "session_count": r["session_count"],
        "asn": r["asn"],
        "reputation": r["reputation"],
    }
