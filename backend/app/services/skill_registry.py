import os
import re
from pathlib import Path
from typing import List, Dict, Any, Optional
from app.config import SKILLS_DIR
from app.database import get_db_connection

class SkillRegistryService:
    def __init__(self):
        self.skills_dir = Path(SKILLS_DIR)
        self.categories = [
            "Cybersecurity Architecture",
            "Honeypot Engineering",
            "Python Backend Development",
            "FastAPI",
            "React and TypeScript",
            "UI/UX Design",
            "AI/ML Engineering",
            "Threat Intelligence",
            "MITRE ATT&CK",
            "Digital Forensics",
            "Incident Response",
            "Docker and DevSecOps",
            "Database Engineering",
            "API Security",
            "Software Testing",
            "Research and Documentation",
        ]

    def _parse_skill_file(self, file_path: Path) -> Optional[Dict[str, Any]]:
        try:
            content = file_path.read_text(encoding="utf-8")
            # Parse YAML frontmatter
            fm_match = re.search(r"^---\s*\n(.*?)\n---\s*\n", content, re.DOTALL)
            frontmatter = {}
            body = content
            if fm_match:
                fm_raw = fm_match.group(1)
                body = content[fm_match.end():]
                for line in fm_raw.split("\n"):
                    if ":" in line:
                        k, v = line.split(":", 1)
                        frontmatter[k.strip()] = v.strip()

            skill_id = frontmatter.get("name", file_path.parent.name)
            title = re.search(r"^#\s+(.*?)$", body, re.MULTILINE)
            name = title.group(1).strip() if title else skill_id.replace("-", " ").title()

            def extract_section_list(header_name: str) -> List[str]:
                pattern = rf"##\s+{re.escape(header_name)}.*?\n(.*?)(?=\n##|\Z)"
                match = re.search(pattern, body, re.DOTALL | re.IGNORECASE)
                if not match:
                    return []
                lines = match.group(1).strip().split("\n")
                items = []
                for line in lines:
                    line = line.strip()
                    if line.startswith("-") or line.startswith("*"):
                        item = line.lstrip("-* ").strip()
                        if item.startswith("[ ]") or item.startswith("[x]"):
                            item = item[3:].strip()
                        if item:
                            items.append(item)
                    elif re.match(r"^\d+\.", line):
                        item = re.sub(r"^\d+\.\s*", "", line).strip()
                        if item:
                            items.append(item)
                return items

            category_match = re.search(r"##\s+Category.*?\n([^\n#]+)", body, re.IGNORECASE)
            category = category_match.group(1).strip() if category_match else "Cybersecurity Architecture"

            description = frontmatter.get("description", "")
            if not description:
                desc_match = re.search(r"##\s+Skill Purpose.*?\n(.*?)(?=\n##|\Z)", body, re.DOTALL | re.IGNORECASE)
                description = desc_match.group(1).strip() if desc_match else f"Operational guide for {name}."

            return {
                "id": skill_id,
                "name": name,
                "category": category,
                "description": description,
                "prerequisites": extract_section_list("Prerequisites") or ["Python 3.13", "Linux / Bash"],
                "required_tools": extract_section_list("Required Tools") or ["git", "curl", "python"],
                "learning_objectives": extract_section_list("Learning Objectives") or ["Master domain workflow"],
                "implementation_instructions": extract_section_list("Technical Workflow") or extract_section_list("Implementation Instructions") or ["1. Inspect target", "2. Execute"],
                "best_practices": extract_section_list("Best Practices") or extract_section_list("Implementation Standards") or ["Maintain isolation"],
                "security_considerations": extract_section_list("Security Requirements") or extract_section_list("Security Considerations") or ["Sanitize inputs"],
                "validation_checklist": extract_section_list("Completion Checklist") or extract_section_list("Validation Checklist") or ["Verify tests pass"],
                "related_modules": [m.strip("` ") for m in extract_section_list("Related SentinelX Modules") or ["backend/app"]],
                "status": "verified",
                "progress_status": "completed",
                "dependencies": [d.strip("` ") for d in extract_section_list("Prerequisites") if "skill" in d.lower() or "-" in d] or [],
                "raw_markdown": content,
            }
        except Exception as e:
            print(f"Error parsing skill at {file_path}: {e}")
            return None

    def get_all_skills(self) -> List[Dict[str, Any]]:
        skills = []
        if self.skills_dir.exists():
            for folder in self.skills_dir.iterdir():
                if folder.is_dir():
                    skill_file = folder / "SKILL.md"
                    if skill_file.exists():
                        skill_data = self._parse_skill_file(skill_file)
                        if skill_data:
                            skills.append(skill_data)

        # Merge with SQLite custom_skills table
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM custom_skills")
        rows = cursor.fetchall()
        import json
        for row in rows:
            skill = {
                "id": row["id"],
                "name": row["name"],
                "category": row["category"],
                "description": row["description"],
                "prerequisites": json.loads(row["prerequisites"] or "[]"),
                "required_tools": json.loads(row["required_tools"] or "[]"),
                "learning_objectives": json.loads(row["learning_objectives"] or "[]"),
                "implementation_instructions": json.loads(row["implementation_instructions"] or "[]"),
                "best_practices": json.loads(row["best_practices"] or "[]"),
                "security_considerations": json.loads(row["security_considerations"] or "[]"),
                "validation_checklist": json.loads(row["validation_checklist"] or "[]"),
                "related_modules": json.loads(row["related_modules"] or "[]"),
                "status": row["status"],
                "progress_status": row["progress_status"],
                "dependencies": json.loads(row["dependencies"] or "[]"),
                "raw_markdown": row["raw_markdown"],
            }
            # Replace if already exists, else append
            existing_idx = next((i for i, s in enumerate(skills) if s["id"] == skill["id"]), None)
            if existing_idx is not None:
                skills[existing_idx] = skill
            else:
                skills.append(skill)
        conn.close()

        return skills

    def get_skill_by_id(self, skill_id: str) -> Optional[Dict[str, Any]]:
        all_skills = self.get_all_skills()
        for s in all_skills:
            if s["id"] == skill_id:
                return s
        return None

    def save_skill(self, skill_dict: Dict[str, Any]) -> Dict[str, Any]:
        skill_id = skill_dict.get("id") or f"custom-{skill_dict.get('name', 'skill').lower().replace(' ', '-')}"
        skill_dict["id"] = skill_id

        # Write to SQLite
        import json
        conn = get_db_connection()
        conn.execute(
            """
            INSERT OR REPLACE INTO custom_skills (
                id, name, category, description, prerequisites, required_tools,
                learning_objectives, implementation_instructions, best_practices,
                security_considerations, validation_checklist, related_modules,
                status, progress_status, dependencies, raw_markdown
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                skill_id,
                skill_dict.get("name", "Custom Skill"),
                skill_dict.get("category", "Cybersecurity Architecture"),
                skill_dict.get("description", ""),
                json.dumps(skill_dict.get("prerequisites", [])),
                json.dumps(skill_dict.get("required_tools", [])),
                json.dumps(skill_dict.get("learning_objectives", [])),
                json.dumps(skill_dict.get("implementation_instructions", [])),
                json.dumps(skill_dict.get("best_practices", [])),
                json.dumps(skill_dict.get("security_considerations", [])),
                json.dumps(skill_dict.get("validation_checklist", [])),
                json.dumps(skill_dict.get("related_modules", [])),
                skill_dict.get("status", "experimental"),
                skill_dict.get("progress_status", "available"),
                json.dumps(skill_dict.get("dependencies", [])),
                skill_dict.get("raw_markdown", ""),
            )
        )
        conn.commit()
        conn.close()
        return skill_dict

    def query_ai_skills(self, task_query: str) -> Dict[str, Any]:
        """
        AI Skill Access:
        1. Identify current development task from task_query.
        2. Identify required skills via semantic keyword matching.
        3. Retrieve relevant skill instructions.
        4. Provide checklist validation.
        """
        all_skills = self.get_all_skills()
        query = task_query.lower()

        matched_skills = []
        for s in all_skills:
            score = 0
            # Match keywords
            words = query.split()
            for w in words:
                if len(w) > 3:
                    if w in s["name"].lower():
                        score += 3
                    if w in s["category"].lower():
                        score += 2
                    if w in s["description"].lower():
                        score += 1
            if score > 0:
                matched_skills.append((score, s))

        matched_skills.sort(key=lambda x: x[0], reverse=True)
        top_skills = [s for _, s in matched_skills[:4]] if matched_skills else all_skills[:3]

        all_instructions = []
        all_checklist = []
        for s in top_skills:
            for ins in s.get("implementation_instructions", []):
                all_instructions.append(f"[{s['name']}] {ins}")
            for chk in s.get("validation_checklist", []):
                all_checklist.append(f"[{s['name']}] {chk}")

        return {
            "recommended_skills": top_skills,
            "instructions": all_instructions[:8],
            "checklist": all_checklist[:6],
        }

skill_registry = SkillRegistryService()
