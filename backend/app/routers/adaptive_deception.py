from fastapi import APIRouter, HTTPException, Depends
from typing import Optional
from app.services.deception_engine import deception_engine
from app.schemas import DeceptionAdaptRequest
from app.database import get_db_connection
from app.services.auth import get_optional_user

router = APIRouter(prefix="/api/adaptive-deception", tags=["Adaptive Deception"])

@router.get("")
def get_deception_state(session_id: Optional[str] = None):
    conn = get_db_connection()
    cursor = conn.cursor()
    if session_id:
        cursor.execute("SELECT * FROM deception_history WHERE session_id = ? ORDER BY timestamp DESC LIMIT 15", (session_id,))
    else:
        cursor.execute("SELECT * FROM deception_history ORDER BY timestamp DESC LIMIT 15")
    rows = cursor.fetchall()
    conn.close()

    history = [dict(r) for r in rows]
    session_state = deception_engine.get_session_state(session_id)

    return {
        "session_id": session_state.session_id,
        "target_ip": session_state.target_ip,
        "current_strategy": session_state.current_strategy,
        "previous_strategy": session_state.previous_strategy,
        "trigger_event": session_state.trigger_event,
        "trigger_behavior": session_state.trigger_behavior,
        "selected_decoy": session_state.selected_decoy,
        "decision_explanation": session_state.decision_explanation,
        "execution_status": session_state.execution_status,
        "outcome": session_state.outcome,
        "loop_stages": deception_engine.get_loop_stages(session_id),
        "adaptation_history": history
    }

@router.post("/adapt")
def adapt_strategy(
    req: DeceptionAdaptRequest,
    current_user: Optional[dict] = Depends(get_optional_user)
):
    if not current_user:
        raise HTTPException(status_code=401, detail="Authentication required to adapt deception strategy.")
    if current_user.get("role") not in ["admin", "analyst"]:
        raise HTTPException(status_code=403, detail=f"Role '{current_user.get('role')}' unauthorized to adapt deception strategy.")
    res = deception_engine.adapt_strategy(req.strategy, req.target_ip, session_id=req.session_id)
    return {
        "success": True,
        "message": f"Adaptive Deception Engine engaged {req.strategy.upper()} on decoy {res['decoy']}.",
        "details": res
    }
