from fastapi import APIRouter, HTTPException, Depends
from typing import Optional, Dict, Any
from pydantic import BaseModel
from app.services.stix_service import stix_service
from app.services.auth import get_optional_user, require_analyst

router = APIRouter(prefix="/api/threat-intel/stix", tags=["STIX Threat Intel"])

class STIXImportPayload(BaseModel):
    bundle: Dict[str, Any]

@router.get("/export")
def export_stix_threat_intel(current_user: Optional[dict] = Depends(get_optional_user)):
    """
    Exports SentinelX honeypot indicators, attacker clusters, and MITRE techniques
    as an OASIS STIX 2.1 standard JSON bundle.
    """
    try:
        bundle = stix_service.export_stix_bundle()
        return bundle
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to generate STIX 2.1 bundle: {str(e)}")

@router.post("/import")
def import_stix_threat_intel(
    payload: STIXImportPayload,
    current_user: Optional[dict] = Depends(get_optional_user)
):
    """
    Imports and parses an external STIX 2.1 JSON bundle into the SentinelX Threat Intelligence cache.
    """
    if not current_user:
        raise HTTPException(status_code=401, detail="Authentication required to import STIX threat intel.")
    if current_user.get("role") not in ["admin", "analyst"]:
        raise HTTPException(status_code=403, detail=f"Role '{current_user.get('role')}' unauthorized to import STIX intel.")
    try:
        res = stix_service.import_stix_bundle(payload.bundle)
        return res
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to import STIX bundle: {str(e)}")
