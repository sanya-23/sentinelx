import React, { useState, useEffect } from 'react';
import {
  BookOpen,
  Search,
  Plus,
  Edit3,
  CheckCircle2,
  AlertCircle,
  Download,
  Upload,
  Network,
  Cpu,
  RefreshCw,
  GitBranch,
  Layers,
  FileText,
  X,
  Play,
  CheckSquare,
  ShieldCheck,
  ChevronRight,
  ExternalLink,
} from 'lucide-react';
import { Skill } from '../types';
import { api } from '../services/api';

export const SkillBuilder: React.FC = () => {
  const [skills, setSkills] = useState<Skill[]>([]);
  const [categories, setCategories] = useState<string[]>([]);
  const [loading, setLoading] = useState(true);
  const [selectedCategory, setSelectedCategory] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedSkill, setSelectedSkill] = useState<Skill | null>(null);
  const [activeTab, setActiveTab] = useState<'catalogue' | 'graph' | 'ai-access' | 'progress'>('catalogue');

  // Skill Editor Modal State
  const [editorOpen, setEditorOpen] = useState(false);
  const [editSkillData, setEditSkillData] = useState<Partial<Skill>>({});

  // AI Skill Access State
  const [taskQuery, setTaskQuery] = useState('');
  const [aiQueryResult, setAiQueryResult] = useState<any>(null);
  const [aiLoading, setAiLoading] = useState(false);

  const fetchSkills = async () => {
    try {
      setLoading(true);
      const res = await api.getSkills();
      setSkills(res.skills || []);
      setCategories(res.categories || []);
      if (res.skills && res.skills.length > 0 && !selectedSkill) {
        setSelectedSkill(res.skills[0]);
      }
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchSkills();
  }, []);

  const handleCreateNewSkill = () => {
    setEditSkillData({
      id: `skill-${Date.now()}`,
      name: 'New Custom Skill',
      category: 'Cybersecurity Architecture',
      description: 'Comprehensive workflow and procedures for SentinelX...',
      prerequisites: ['Python 3.13', 'FastAPI'],
      required_tools: ['git', 'curl', 'docker'],
      learning_objectives: ['Master adaptive deception pipelines'],
      implementation_instructions: ['Inspect configuration', 'Execute test suites'],
      best_practices: ['Follow least privilege', 'Preserve state isolation'],
      security_considerations: ['Never expose credentials', 'Sanitize honeypot commands'],
      validation_checklist: ['Code passes linter', 'Unit tests pass'],
      related_modules: ['backend/app/services/deception_engine.py'],
      status: 'experimental',
      progress_status: 'available',
      dependencies: ['cybersecurity-architecture'],
    });
    setEditorOpen(true);
  };

  const handleEditSkill = (skill: Skill) => {
    setEditSkillData({ ...skill });
    setEditorOpen(true);
  };

  const handleSaveSkill = async () => {
    try {
      await api.saveSkill(editSkillData);
      setEditorOpen(false);
      await fetchSkills();
    } catch (err: any) {
      alert(`Error saving skill: ${err.message}`);
    }
  };

  const handleExportMarkdown = (skill: Skill) => {
    const markdown = skill.raw_markdown || `---
name: ${skill.id}
description: ${skill.description}
---

# ${skill.name}

## Category
${skill.category}

## Prerequisites
${skill.prerequisites.map(p => `- ${p}`).join('\n')}

## Required Tools
${skill.required_tools.map(t => `- ${t}`).join('\n')}

## Learning Objectives
${skill.learning_objectives.map(o => `- ${o}`).join('\n')}

## Implementation Instructions
${skill.implementation_instructions.map((ins, i) => `${i + 1}. ${ins}`).join('\n')}

## Best Practices
${skill.best_practices.map(b => `- ${b}`).join('\n')}

## Security Considerations
${skill.security_considerations.map(s => `- ${s}`).join('\n')}

## Validation Checklist
${skill.validation_checklist.map(c => `- [ ] ${c}`).join('\n')}

## Related Project Modules
${skill.related_modules.map(m => `- \`${m}\``).join('\n')}
`;
    const blob = new Blob([markdown], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${skill.id}-SKILL.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleAIQuery = async () => {
    if (!taskQuery.trim()) return;
    try {
      setAiLoading(true);
      const res = await api.queryAISkills(taskQuery);
      setAiQueryResult(res);
    } catch (err: any) {
      alert(`Failed to query AI skills: ${err.message}`);
    } finally {
      setAiLoading(false);
    }
  };

  const filteredSkills = skills.filter((s) => {
    const matchesCategory = selectedCategory === 'all' || s.category === selectedCategory;
    const matchesSearch = !searchQuery ||
      s.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
      s.description.toLowerCase().includes(searchQuery.toLowerCase()) ||
      s.category.toLowerCase().includes(searchQuery.toLowerCase());
    return matchesCategory && matchesSearch;
  });

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 border-b border-soc-border pb-4">
        <div>
          <h1 className="text-xl font-bold font-mono tracking-wide text-soc-text flex items-center gap-2">
            <BookOpen className="w-5 h-5 text-soc-accent" />
            PROJECT SKILL BUILDER & AGENT SKILL REGISTRY
          </h1>
          <p className="text-xs text-soc-muted mt-0.5">
            17 Structured Antigravity Skills, Dependency Graphs, AI Skill Retrieval & Checklist Verification
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={handleCreateNewSkill}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-soc-accent/10 border border-soc-accent/40 text-soc-accent hover:bg-soc-accent/20 rounded text-xs font-mono transition-colors"
          >
            <Plus className="w-3.5 h-3.5" /> Author New Skill
          </button>
          <button
            onClick={fetchSkills}
            className="p-1.5 rounded bg-soc-card border border-soc-border text-soc-muted hover:text-soc-text"
            title="Reload registry"
          >
            <RefreshCw className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      {/* Navigation Tabs */}
      <div className="flex items-center gap-2 border-b border-soc-border pb-2 text-xs font-mono">
        <button
          onClick={() => setActiveTab('catalogue')}
          className={`flex items-center gap-1.5 px-3 py-1.5 rounded transition-colors ${
            activeTab === 'catalogue' ? 'bg-soc-elevated text-soc-accent border border-soc-accent/40 font-bold' : 'text-soc-muted hover:text-soc-text'
          }`}
        >
          <BookOpen className="w-3.5 h-3.5" /> Skill Catalogue ({skills.length})
        </button>
        <button
          onClick={() => setActiveTab('graph')}
          className={`flex items-center gap-1.5 px-3 py-1.5 rounded transition-colors ${
            activeTab === 'graph' ? 'bg-soc-elevated text-soc-accent border border-soc-accent/40 font-bold' : 'text-soc-muted hover:text-soc-text'
          }`}
        >
          <Network className="w-3.5 h-3.5" /> Dependency Graph
        </button>
        <button
          onClick={() => setActiveTab('ai-access')}
          className={`flex items-center gap-1.5 px-3 py-1.5 rounded transition-colors ${
            activeTab === 'ai-access' ? 'bg-soc-elevated text-soc-accent2 border border-soc-accent2/40 font-bold' : 'text-soc-muted hover:text-soc-text'
          }`}
        >
          <Cpu className="w-3.5 h-3.5" /> AI Skill Access
        </button>
        <button
          onClick={() => setActiveTab('progress')}
          className={`flex items-center gap-1.5 px-3 py-1.5 rounded transition-colors ${
            activeTab === 'progress' ? 'bg-soc-elevated text-emerald-400 border border-emerald-500/40 font-bold' : 'text-soc-muted hover:text-soc-text'
          }`}
        >
          <CheckSquare className="w-3.5 h-3.5" /> Skill Progress
        </button>
      </div>

      {/* TAB 1: SKILL CATALOGUE */}
      {activeTab === 'catalogue' && (
        <div className="space-y-4">
          {/* Filter Bar */}
          <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-3 bg-soc-card border border-soc-border rounded-lg p-3">
            <div className="flex flex-wrap items-center gap-2">
              <select
                value={selectedCategory}
                onChange={(e) => setSelectedCategory(e.target.value)}
                className="bg-soc-secondary border border-soc-border text-xs text-soc-text rounded px-2.5 py-1.5 font-mono focus:outline-none focus:border-soc-accent"
              >
                <option value="all">All Categories ({categories.length})</option>
                {categories.map((c) => (
                  <option key={c} value={c}>{c}</option>
                ))}
              </select>
            </div>

            <div className="relative w-full md:w-64">
              <Search className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2 text-soc-dim" />
              <input
                type="text"
                placeholder="Search skills, tools, modules..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="w-full bg-soc-secondary border border-soc-border rounded pl-8 pr-3 py-1.5 text-xs text-soc-text font-mono focus:outline-none focus:border-soc-accent"
              />
            </div>
          </div>

          {/* Main Grid: Catalogue & Detail Inspection */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            {/* Skills Grid (2 cols) */}
            <div className="lg:col-span-2 grid grid-cols-1 md:grid-cols-2 gap-4">
              {filteredSkills.map((skill) => {
                const isSelected = selectedSkill?.id === skill.id;
                return (
                  <div
                    key={skill.id}
                    onClick={() => setSelectedSkill(skill)}
                    className={`cursor-pointer bg-soc-card border rounded-lg p-4 flex flex-col justify-between transition-all duration-200 ${
                      isSelected ? 'bg-soc-elevated border-soc-accent shadow-soc-glow' : 'border-soc-border hover:border-soc-border/80'
                    }`}
                  >
                    <div>
                      <div className="flex items-center justify-between mb-2">
                        <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-soc-secondary border border-soc-border text-soc-accent">
                          {skill.category}
                        </span>
                        <span className={`text-[9px] font-mono font-bold px-1.5 py-0.5 rounded uppercase ${
                          skill.status === 'verified' ? 'bg-emerald-950/60 text-emerald-400 border border-emerald-500/40' :
                          'bg-amber-950/60 text-amber-400 border border-amber-500/40'
                        }`}>
                          {skill.status}
                        </span>
                      </div>

                      <h3 className="text-sm font-bold font-mono text-soc-text mb-1 leading-snug">
                        {skill.name}
                      </h3>
                      <p className="text-xs text-soc-muted font-sans line-clamp-2 mb-3 leading-relaxed">
                        {skill.description}
                      </p>
                    </div>

                    <div className="pt-2 border-t border-soc-border/50 flex items-center justify-between text-[11px] font-mono text-soc-dim">
                      <span>{skill.validation_checklist.length} Checkpoints</span>
                      <span className="text-soc-accent hover:underline flex items-center gap-0.5">
                        Details <ChevronRight className="w-3 h-3" />
                      </span>
                    </div>
                  </div>
                );
              })}
            </div>

            {/* Selected Skill Details Panel (1 col) */}
            <div className="bg-soc-card border border-soc-border rounded-lg p-5 font-sans flex flex-col">
              {selectedSkill ? (
                <>
                  <div className="flex items-center justify-between border-b border-soc-border pb-3 mb-4">
                    <div>
                      <span className="text-[10px] font-mono text-soc-dim uppercase block">
                        {selectedSkill.category}
                      </span>
                      <h3 className="text-sm font-bold font-mono text-soc-text">
                        {selectedSkill.name}
                      </h3>
                    </div>

                    <div className="flex items-center gap-1.5">
                      <button
                        onClick={() => handleEditSkill(selectedSkill)}
                        className="p-1.5 rounded bg-soc-secondary border border-soc-border hover:bg-soc-hover text-soc-muted hover:text-soc-text"
                        title="Edit Skill"
                      >
                        <Edit3 className="w-3.5 h-3.5" />
                      </button>
                      <button
                        onClick={() => handleExportMarkdown(selectedSkill)}
                        className="p-1.5 rounded bg-soc-secondary border border-soc-border hover:bg-soc-hover text-soc-accent hover:text-soc-text"
                        title="Export Markdown"
                      >
                        <Download className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>

                  <div className="space-y-4 flex-1 text-xs font-mono overflow-y-auto max-h-[600px] pr-1">
                    <div>
                      <h4 className="text-[11px] font-bold uppercase tracking-wider text-soc-dim mb-1 font-mono">
                        Overview
                      </h4>
                      <p className="text-xs text-soc-muted font-sans leading-relaxed">
                        {selectedSkill.description}
                      </p>
                    </div>

                    <div>
                      <h4 className="text-[11px] font-bold uppercase tracking-wider text-soc-dim mb-1 font-mono">
                        Prerequisites & Tools
                      </h4>
                      <div className="flex flex-wrap gap-1">
                        {selectedSkill.prerequisites.concat(selectedSkill.required_tools).map((item, i) => (
                          <span key={i} className="px-1.5 py-0.5 rounded bg-soc-secondary border border-soc-border text-[10px] text-soc-text">
                            {item}
                          </span>
                        ))}
                      </div>
                    </div>

                    <div>
                      <h4 className="text-[11px] font-bold uppercase tracking-wider text-soc-dim mb-1 font-mono">
                        Implementation Instructions
                      </h4>
                      <div className="space-y-1 font-sans text-soc-text text-[11px]">
                        {selectedSkill.implementation_instructions.map((ins, i) => (
                          <div key={i} className="flex items-start gap-1.5">
                            <span className="font-mono text-soc-accent font-bold">{i + 1}.</span>
                            <span>{ins}</span>
                          </div>
                        ))}
                      </div>
                    </div>

                    <div>
                      <h4 className="text-[11px] font-bold uppercase tracking-wider text-soc-dim mb-1 font-mono">
                        Validation Checklist
                      </h4>
                      <div className="space-y-1 font-mono text-[11px]">
                        {selectedSkill.validation_checklist.map((chk, i) => (
                          <div key={i} className="flex items-center gap-2 p-1.5 rounded bg-soc-secondary/60 border border-soc-border/50 text-soc-text">
                            <CheckSquare className="w-3 h-3 text-emerald-400 shrink-0" />
                            <span>{chk}</span>
                          </div>
                        ))}
                      </div>
                    </div>

                    <div>
                      <h4 className="text-[11px] font-bold uppercase tracking-wider text-soc-dim mb-1 font-mono">
                        Related Modules
                      </h4>
                      <div className="space-y-1 font-mono text-[10px] text-soc-accent">
                        {selectedSkill.related_modules.map((mod, i) => (
                          <div key={i} className="p-1 rounded bg-soc-secondary border border-soc-border truncate">
                            {mod}
                          </div>
                        ))}
                      </div>
                    </div>
                  </div>
                </>
              ) : (
                <div className="py-12 text-center text-soc-dim text-xs font-mono">
                  Select a skill from the catalogue to inspect details.
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: DEPENDENCY GRAPH */}
      {activeTab === 'graph' && (
        <div className="bg-soc-card border border-soc-border rounded-lg p-6 space-y-6">
          <div>
            <h3 className="text-sm font-bold font-mono tracking-wide text-soc-text mb-1">
              SKILL DEPENDENCY HIERARCHY
            </h3>
            <p className="text-xs text-soc-muted font-sans">
              Visualizes foundational prerequisites, engineering tiers, and downstream specialized skills.
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6 font-mono text-xs">
            {/* Cluster 1: Architecture & Honeypot */}
            <div className="bg-soc-secondary p-4 rounded-lg border border-soc-border space-y-3">
              <div className="text-xs font-bold text-soc-accent uppercase border-b border-soc-border pb-1">
                Cybersecurity Core
              </div>
              <div className="p-2.5 rounded bg-soc-elevated border border-soc-accent/40 text-soc-text font-bold">
                Cybersecurity Architecture
              </div>
              <div className="pl-4 space-y-2 border-l-2 border-soc-accent/40">
                <div className="p-2 rounded bg-soc-card border border-soc-border text-soc-muted">
                  &rarr; Honeypot Engineering
                </div>
                <div className="p-2 rounded bg-soc-card border border-soc-border text-soc-muted">
                  &rarr; Threat Intelligence
                </div>
                <div className="p-2 rounded bg-soc-card border border-soc-border text-soc-muted">
                  &rarr; Incident Response
                </div>
              </div>
            </div>

            {/* Cluster 2: Python Backend */}
            <div className="bg-soc-secondary p-4 rounded-lg border border-soc-border space-y-3">
              <div className="text-xs font-bold text-emerald-400 uppercase border-b border-soc-border pb-1">
                Backend Stack
              </div>
              <div className="p-2.5 rounded bg-soc-elevated border border-emerald-500/40 text-soc-text font-bold">
                Python Backend
              </div>
              <div className="pl-4 space-y-2 border-l-2 border-emerald-500/40">
                <div className="p-2 rounded bg-soc-card border border-soc-border text-soc-muted">
                  &rarr; FastAPI Development
                </div>
                <div className="p-2 rounded bg-soc-card border border-soc-border text-soc-muted">
                  &rarr; Database Engineering
                </div>
                <div className="p-2 rounded bg-soc-card border border-soc-border text-soc-muted">
                  &rarr; API Security
                </div>
              </div>
            </div>

            {/* Cluster 3: AI/ML Engineering */}
            <div className="bg-soc-secondary p-4 rounded-lg border border-soc-border space-y-3">
              <div className="text-xs font-bold text-soc-accent2 uppercase border-b border-soc-border pb-1">
                Artificial Intelligence
              </div>
              <div className="p-2.5 rounded bg-soc-elevated border border-soc-accent2/40 text-soc-text font-bold">
                AI/ML Threat Detection
              </div>
              <div className="pl-4 space-y-2 border-l-2 border-soc-accent2/40">
                <div className="p-2 rounded bg-soc-card border border-soc-border text-soc-muted">
                  &rarr; Adaptive Deception
                </div>
                <div className="p-2 rounded bg-soc-card border border-soc-border text-soc-muted">
                  &rarr; Digital Forensics
                </div>
              </div>
            </div>

            {/* Cluster 4: React & SOC UX */}
            <div className="bg-soc-secondary p-4 rounded-lg border border-soc-border space-y-3">
              <div className="text-xs font-bold text-amber-400 uppercase border-b border-soc-border pb-1">
                Frontend & Operations
              </div>
              <div className="p-2.5 rounded bg-soc-elevated border border-amber-500/40 text-soc-text font-bold">
                React & TypeScript
              </div>
              <div className="pl-4 space-y-2 border-l-2 border-amber-500/40">
                <div className="p-2 rounded bg-soc-card border border-soc-border text-soc-muted">
                  &rarr; SOC Dashboard UX
                </div>
                <div className="p-2 rounded bg-soc-card border border-soc-border text-soc-muted">
                  &rarr; Software Testing
                </div>
                <div className="p-2 rounded bg-soc-card border border-soc-border text-soc-muted">
                  &rarr; Research Documentation
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* TAB 3: AI SKILL ACCESS */}
      {activeTab === 'ai-access' && (
        <div className="bg-soc-card border border-soc-border rounded-lg p-6 space-y-6 font-sans">
          <div>
            <h3 className="text-sm font-bold font-mono tracking-wide text-soc-text mb-1">
              AI ASSISTANT SKILL QUERY & WORKFLOW RETRIEVAL
            </h3>
            <p className="text-xs text-soc-muted">
              Select or describe a development task to dynamically load required skills, implementation workflows, and validation checklists.
            </p>
          </div>

          <div className="flex gap-3">
            <input
              type="text"
              placeholder="e.g. Implement adaptive tarpit latency delay for brute-force attacks in FastAPI..."
              value={taskQuery}
              onChange={(e) => setTaskQuery(e.target.value)}
              className="flex-1 bg-soc-secondary border border-soc-border rounded p-2.5 text-xs text-soc-text font-mono focus:outline-none focus:border-soc-accent"
            />
            <button
              onClick={handleAIQuery}
              disabled={aiLoading}
              className="px-4 py-2 bg-soc-accent2/20 border border-soc-accent2/50 text-soc-accent2 hover:bg-soc-accent2/30 rounded font-mono text-xs flex items-center gap-2 transition-colors"
            >
              {aiLoading ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Cpu className="w-3.5 h-3.5" />}
              Retrieve Skills
            </button>
          </div>

          {aiQueryResult && (
            <div className="space-y-4 pt-4 border-t border-soc-border font-mono text-xs">
              <div>
                <h4 className="text-xs font-bold text-soc-accent uppercase tracking-wider mb-2">
                  Retrieved Required Skills ({aiQueryResult.recommended_skills.length})
                </h4>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  {aiQueryResult.recommended_skills.map((s: Skill) => (
                    <div key={s.id} className="p-3 rounded bg-soc-secondary border border-soc-border">
                      <div className="flex justify-between items-center mb-1">
                        <span className="font-bold text-soc-text">{s.name}</span>
                        <span className="text-[10px] text-emerald-400 font-bold uppercase">{s.status}</span>
                      </div>
                      <p className="text-[11px] text-soc-muted font-sans">{s.description}</p>
                    </div>
                  ))}
                </div>
              </div>

              <div>
                <h4 className="text-xs font-bold text-soc-text uppercase tracking-wider mb-2">
                  Sequential Implementation Instructions
                </h4>
                <div className="bg-soc-secondary p-3.5 rounded border border-soc-border space-y-1.5 font-sans">
                  {aiQueryResult.instructions.map((ins: string, i: number) => (
                    <div key={i} className="flex items-start gap-2 text-xs text-soc-muted">
                      <span className="font-mono text-soc-accent font-bold">{i + 1}.</span>
                      <span>{ins}</span>
                    </div>
                  ))}
                </div>
              </div>

              <div>
                <h4 className="text-xs font-bold text-amber-400 uppercase tracking-wider mb-2">
                  Mandatory Validation Checklist
                </h4>
                <div className="space-y-1.5">
                  {aiQueryResult.checklist.map((chk: string, i: number) => (
                    <div key={i} className="flex items-center gap-2 p-2 rounded bg-soc-elevated border border-soc-border text-xs text-soc-text">
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                      <span>{chk}</span>
                    </div>
                  ))}
                </div>
              </div>

              <div className="p-3 bg-soc-secondary/60 rounded border border-soc-border text-[11px] text-soc-dim font-sans leading-relaxed">
                <strong>Safety Verification:</strong> Skill retrieval executes locally against the `.agent/skills/` repository without sending private codebase files or API secrets externally.
              </div>
            </div>
          )}
        </div>
      )}

      {/* TAB 4: SKILL PROGRESS */}
      {activeTab === 'progress' && (
        <div className="bg-soc-card border border-soc-border rounded-lg p-6 space-y-6">
          <div>
            <h3 className="text-sm font-bold font-mono tracking-wide text-soc-text mb-1">
              ENGINEERING SKILL VERIFICATION & TASK COMPLETION STATUS
            </h3>
            <p className="text-xs text-soc-muted font-sans">
              Progress tracking across all 17 core engineering disciplines in SentinelX.
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-4 gap-4 font-mono text-center">
            <div className="bg-soc-secondary p-4 rounded border border-soc-border">
              <span className="text-[10px] text-soc-dim uppercase">Total Skills</span>
              <div className="text-2xl font-bold text-soc-text mt-1">{skills.length}</div>
            </div>
            <div className="bg-soc-secondary p-4 rounded border border-soc-border">
              <span className="text-[10px] text-soc-dim uppercase">Verified</span>
              <div className="text-2xl font-bold text-emerald-400 mt-1">
                {skills.filter(s => s.status === 'verified').length}
              </div>
            </div>
            <div className="bg-soc-secondary p-4 rounded border border-soc-border">
              <span className="text-[10px] text-soc-dim uppercase">Active In Tasks</span>
              <div className="text-2xl font-bold text-soc-accent mt-1">
                {skills.filter(s => s.progress_status === 'completed' || s.progress_status === 'in_progress').length}
              </div>
            </div>
            <div className="bg-soc-secondary p-4 rounded border border-soc-border">
              <span className="text-[10px] text-soc-dim uppercase">Under Review</span>
              <div className="text-2xl font-bold text-amber-400 mt-1">
                {skills.filter(s => s.progress_status === 'review_required').length}
              </div>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left font-mono text-xs">
              <thead className="bg-soc-secondary text-soc-dim text-[11px] uppercase tracking-wider">
                <tr>
                  <th className="py-2.5 px-3">Skill Identifier</th>
                  <th className="py-2.5 px-3">Category</th>
                  <th className="py-2.5 px-3">Verification</th>
                  <th className="py-2.5 px-3">Task Progress</th>
                  <th className="py-2.5 px-3">Related SentinelX Module</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-border/50">
                {skills.map((s) => (
                  <tr key={s.id} className="hover:bg-soc-hover transition-colors">
                    <td className="py-2.5 px-3 text-soc-text font-bold">{s.name}</td>
                    <td className="py-2.5 px-3 text-soc-muted">{s.category}</td>
                    <td className="py-2.5 px-3">
                      <span className={`px-2 py-0.5 rounded text-[10px] uppercase font-bold ${
                        s.status === 'verified' ? 'bg-emerald-950/60 text-emerald-400 border border-emerald-500/40' :
                        'bg-amber-950/60 text-amber-400 border border-amber-500/40'
                      }`}>
                        {s.status}
                      </span>
                    </td>
                    <td className="py-2.5 px-3">
                      <span className="text-soc-accent capitalize font-bold">
                        {s.progress_status.replace('_', ' ')}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 text-soc-dim text-[11px] truncate max-w-xs">
                      {s.related_modules.join(', ')}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* CREATE / EDIT SKILL MODAL */}
      {editorOpen && (
        <div className="fixed inset-0 bg-black/75 z-50 flex items-center justify-center p-4 backdrop-blur-sm">
          <div className="bg-soc-card border border-soc-border rounded-lg w-full max-w-3xl max-h-[85vh] flex flex-col shadow-2xl font-sans">
            <div className="p-4 border-b border-soc-border flex items-center justify-between bg-soc-secondary">
              <h3 className="text-sm font-bold font-mono text-soc-text">
                SKILL AUTHORING & EDITING WORKSPACE
              </h3>
              <button
                onClick={() => setEditorOpen(false)}
                className="p-1 rounded text-soc-muted hover:text-soc-text"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="p-5 overflow-y-auto flex-1 font-mono text-xs space-y-4">
              <div className="grid grid-cols-2 gap-4">
                <div>
                  <label className="text-soc-dim block mb-1">SKILL NAME</label>
                  <input
                    type="text"
                    value={editSkillData.name || ''}
                    onChange={(e) => setEditSkillData({ ...editSkillData, name: e.target.value })}
                    className="w-full bg-soc-secondary border border-soc-border rounded p-2 text-soc-text focus:outline-none focus:border-soc-accent"
                  />
                </div>
                <div>
                  <label className="text-soc-dim block mb-1">CATEGORY</label>
                  <select
                    value={editSkillData.category || ''}
                    onChange={(e) => setEditSkillData({ ...editSkillData, category: e.target.value })}
                    className="w-full bg-soc-secondary border border-soc-border rounded p-2 text-soc-text focus:outline-none focus:border-soc-accent"
                  >
                    {categories.map((c) => (
                      <option key={c} value={c}>{c}</option>
                    ))}
                  </select>
                </div>
              </div>

              <div>
                <label className="text-soc-dim block mb-1">DESCRIPTION</label>
                <textarea
                  rows={3}
                  value={editSkillData.description || ''}
                  onChange={(e) => setEditSkillData({ ...editSkillData, description: e.target.value })}
                  className="w-full bg-soc-secondary border border-soc-border rounded p-2 text-soc-text focus:outline-none focus:border-soc-accent font-sans"
                />
              </div>

              <div className="grid grid-cols-2 gap-4">
                <div>
                  <label className="text-soc-dim block mb-1">VERIFICATION STATUS</label>
                  <select
                    value={editSkillData.status || 'experimental'}
                    onChange={(e) => setEditSkillData({ ...editSkillData, status: e.target.value as any })}
                    className="w-full bg-soc-secondary border border-soc-border rounded p-2 text-soc-text focus:outline-none focus:border-soc-accent"
                  >
                    <option value="verified">Verified</option>
                    <option value="experimental">Experimental</option>
                  </select>
                </div>

                <div>
                  <label className="text-soc-dim block mb-1">PROGRESS STATUS</label>
                  <select
                    value={editSkillData.progress_status || 'available'}
                    onChange={(e) => setEditSkillData({ ...editSkillData, progress_status: e.target.value as any })}
                    className="w-full bg-soc-secondary border border-soc-border rounded p-2 text-soc-text focus:outline-none focus:border-soc-accent"
                  >
                    <option value="available">Available</option>
                    <option value="in_progress">In Progress</option>
                    <option value="completed">Completed</option>
                    <option value="review_required">Review Required</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="text-soc-dim block mb-1">VALIDATION CHECKPOINTS (COMMA-SEPARATED)</label>
                <input
                  type="text"
                  value={(editSkillData.validation_checklist || []).join(', ')}
                  onChange={(e) => setEditSkillData({
                    ...editSkillData,
                    validation_checklist: e.target.value.split(',').map(s => s.trim()).filter(Boolean),
                  })}
                  className="w-full bg-soc-secondary border border-soc-border rounded p-2 text-soc-text focus:outline-none focus:border-soc-accent"
                />
              </div>
            </div>

            <div className="p-4 border-t border-soc-border flex justify-end gap-2 bg-soc-secondary">
              <button
                onClick={() => setEditorOpen(false)}
                className="px-4 py-1.5 bg-soc-card border border-soc-border text-xs text-soc-muted hover:text-soc-text rounded"
              >
                Cancel
              </button>
              <button
                onClick={handleSaveSkill}
                className="px-4 py-1.5 bg-soc-accent text-soc-bg font-bold rounded text-xs hover:bg-sky-400 transition-colors"
              >
                Save Skill
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
