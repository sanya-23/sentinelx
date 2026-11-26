from fastapi import APIRouter
from app.services.ai_detector import ai_detector
from pydantic import BaseModel

router = APIRouter(prefix="/api/detection", tags=["AI Detection Centre"])

class PayloadEvaluateRequest(BaseModel):
    payload: str
    service: str = "SSH"
    port: int = 22

@router.get("")
def get_detection_analytics():
    models = ai_detector.get_models()
    active_model = ai_detector.get_active_model()

    comparison = [
        {"name": m["name"], "precision": m["precision"], "recall": m["recall"], "f1": m["f1_score"], "latency": m["inference_latency_ms"]}
        for m in models
    ]

    return {
        "models": models,
        "activeModel": active_model,
        "comparison": comparison
    }

@router.post("/evaluate")
def evaluate_payload(req: PayloadEvaluateRequest):
    return ai_detector.evaluate_payload(req.payload, req.service, req.port)
