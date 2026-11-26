from fastapi import APIRouter, HTTPException, Depends
from typing import Optional, Dict, Any, List
from pydantic import BaseModel
from app.services.honeypot_collector import honeypot_collector
from app.services.auth import get_optional_user, require_analyst

router = APIRouter(prefix="/api/honeypots/collector", tags=["Honeypot Collector"])

class LogIngestRequest(BaseModel):
    source: str = "cowrie" # "cowrie", "dionaea", "opencanary"
    log_data: str

@router.get("/stats")
def get_collector_stats(current_user: Optional[dict] = Depends(get_optional_user)):
    return {
        "success": True,
        "stats": honeypot_collector.stats
    }

@router.post("/ingest")
def ingest_honeypot_log(
    req: LogIngestRequest,
    current_user: Optional[dict] = Depends(get_optional_user)
):
    if not current_user:
        raise HTTPException(status_code=401, detail="Authentication required to ingest honeypot telemetry.")
    if current_user.get("role") not in ["admin", "analyst"]:
        raise HTTPException(status_code=403, detail=f"Role '{current_user.get('role')}' unauthorized to ingest telemetry.")
    res = honeypot_collector.ingest_raw_log(source=req.source, log_data=req.log_data)
    return res

@router.post("/replay-sample")
def replay_sample_honeypot_session(
    current_user: Optional[dict] = Depends(get_optional_user)
):
    if not current_user:
        raise HTTPException(status_code=401, detail="Authentication required to replay honeypot sessions.")
    if current_user.get("role") not in ["admin", "analyst"]:
        raise HTTPException(status_code=403, detail=f"Role '{current_user.get('role')}' unauthorized to replay telemetry.")
    res = honeypot_collector.replay_sample_session()
    return res
