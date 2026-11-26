# SentinelX Skill Builder & Authoring Guide

This guide explains how to add, edit, verify, export, and utilize skills in the SentinelX cyber deception platform and Antigravity development workflow.

---

## 1. Skill Architecture Overview

Each SentinelX skill encapsulates operational domain knowledge, standardized implementation workflows, and validation checklists. Skills are represented in two locations:

1. **Persistent Filesystem Registry**: Stored on disk at `.agent/skills/<skill-name>/SKILL.md` for native discovery by Antigravity agents.
2. **Interactive SOC Web Registry**: Available inside the SentinelX application via the dedicated **Skill Builder** view (`/api/skills`), allowing live search, editing, dependency visualization, and AI query access.

---

## 2. Standard Skill Schema

Every `SKILL.md` file MUST adhere to the official Antigravity specification with YAML frontmatter followed by structured Markdown sections:

```markdown
---
name: your-skill-identifier
description: A concise 1-2 sentence description of when and why to activate this skill.
---

# Human-Readable Skill Name

## Category
[One of the 16 recognized SentinelX categories]

## Skill Purpose
Clear, actionable explanation of the skill's purpose and scope.

## When to Use This Skill
Bullet points defining trigger conditions and relevant development tasks.

## Required Expertise
Core concepts and background knowledge required.

## Prerequisites
Dependencies on other skills or environment setups.

## Required Tools
CLI tools, binaries, or libraries required to execute the workflow.

## Learning Objectives
Key competencies gained by following the skill.

## Technical Workflow
Numbered, step-by-step procedural workflow for executing the task.

## Implementation Standards
Code formatting, typing, error handling, and performance standards.

## Security Requirements
Security boundaries, input sanitization, and least-privilege principles.

## Testing Requirements
Specific test cases and verification commands to validate changes.

## Common Mistakes
Pitfalls, antipatterns, and frequent errors to avoid.

## Completion Checklist
- [ ] Checkpoint 1
- [ ] Checkpoint 2

## Related SentinelX Modules
Paths to affected files and modules within the SentinelX codebase.
```

---

## 3. How to Author and Update Skills

### Method A: Via the Web UI (Skill Builder Page)
1. Navigate to the **Skill Builder** section in the SentinelX left sidebar.
2. Click **Author New Skill** or click the **Edit** icon on an existing skill card.
3. Complete the form fields (Name, Category, Instructions, Checklist).
4. Click **Save Skill**. The skill is recorded in the SQLite database and can be exported as a Markdown file using the **Export Markdown** button.

### Method B: Directly on the Filesystem
1. Create a directory `.agent/skills/<skill-name>/`.
2. Author `SKILL.md` following the template above.
3. Add the skill to `SKILLS_INDEX.md`.
4. Run `backend/tests/test_api.py` to ensure the skill registry service successfully parses the new document.

---

## 4. How Antigravity AI Agents Access Skills

When the AI Assistant performs an engineering task:
1. **Task Identification**: The agent parses the user request (e.g. "Add a new Canary DB decoy").
2. **Skill Retrieval**: The agent reads the relevant `SKILL.md` files (e.g. `honeypot-engineering`, `adaptive-deception`).
3. **Execution**: The agent follows the numbered technical workflow.
4. **Validation**: The agent cross-checks every item in the **Completion Checklist**.
5. **Memory Recording**: The agent records which skills were utilized in `process_memory.md` and `project_memory/DEVELOPMENT_HISTORY.md`.

> [!IMPORTANT]
> **Data Privacy & Local Security**: Skill retrieval occurs locally within the repository. Project source code, passwords, and private API keys are NEVER transmitted to external AI cloud services.
