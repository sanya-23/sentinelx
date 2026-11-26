from fastapi import APIRouter, HTTPException
from app.services.skill_registry import skill_registry
from app.schemas import SkillSchema, AISkillQueryRequest
from typing import Dict, Any

router = APIRouter(prefix="/api/skills", tags=["Skill Registry"])

@router.get("")
def list_skills():
    skills = skill_registry.get_all_skills()
    return {
        "skills": skills,
        "categories": skill_registry.categories,
        "total": len(skills)
    }

@router.get("/graph")
def get_skill_dependency_graph():
    skills = skill_registry.get_all_skills()
    nodes = []
    edges = []

    for s in skills:
        nodes.append({
            "id": s["id"],
            "name": s["name"],
            "category": s["category"],
            "status": s["status"]
        })
        for dep in s.get("dependencies", []):
            edges.append({
                "source": dep,
                "target": s["id"]
            })

    return {"nodes": nodes, "edges": edges}

@router.get("/{skill_id}")
def get_skill(skill_id: str):
    s = skill_registry.get_skill_by_id(skill_id)
    if not s:
        raise HTTPException(status_code=404, detail="Skill not found in registry")
    return s

@router.post("")
def save_skill(req: Dict[str, Any]):
    saved = skill_registry.save_skill(req)
    return {"success": True, "skill": saved}

@router.post("/ai-access")
def query_ai_skills(req: AISkillQueryRequest):
    return skill_registry.query_ai_skills(req.task_query)
