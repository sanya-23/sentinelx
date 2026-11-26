import React, { useState, useEffect } from 'react';
import {
  Cpu,
  Brain,
  Zap,
  BarChart3,
  Layers,
  CheckCircle2,
  AlertTriangle,
  RefreshCw,
  GitBranch,
  Target,
  Sliders,
} from 'lucide-react';
import { AIDetectionModel } from '../types';
import { api } from '../services/api';

export const AIDetectionCentre: React.FC = () => {
  const [data, setData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [selectedModel, setSelectedModel] = useState<AIDetectionModel | null>(null);

  const fetchDetectionData = async () => {
    try {
      setLoading(true);
      const res = await api.getAIDetection();
      setData(res);
      if (res.activeModel && !selectedModel) {
        setSelectedModel(res.activeModel);
      }
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchDetectionData();
  }, []);

  const { models = [], activeModel, comparison = [] } = data || {};
  const currentModel = selectedModel || activeModel;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 border-b border-soc-border pb-4">
        <div>
          <h1 className="text-xl font-bold font-mono tracking-wide text-soc-text flex items-center gap-2">
            <Cpu className="w-5 h-5 text-soc-accent2" />
            AI THREAT DETECTION & EXPLAINABLE ML CENTRE
          </h1>
          <p className="text-xs text-soc-muted mt-0.5">
            Model Evaluation Benchmarks, Anomaly Scoring Latency & Real-Time Decision Explanations
          </p>
        </div>

        <button
          onClick={fetchDetectionData}
          className="flex items-center gap-1.5 px-3 py-1.5 bg-soc-card border border-soc-border hover:bg-soc-hover text-soc-muted hover:text-soc-text rounded text-xs font-mono transition-colors"
        >
          <RefreshCw className="w-3.5 h-3.5" /> Re-evaluate Inference
        </button>
      </div>

      {/* Model Selection Tabs: Trained vs Experimental vs Rule-Based */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        {models.map((model: AIDetectionModel) => {
          const isSelected = currentModel?.id === model.id;
          return (
            <div
              key={model.id}
              onClick={() => setSelectedModel(model)}
              className={`cursor-pointer bg-soc-card border rounded-lg p-4 transition-all duration-200 ${
                isSelected ? 'border-soc-accent2 bg-soc-elevated shadow-soc-glow' : 'border-soc-border hover:border-soc-border/80'
              }`}
            >
              <div className="flex items-center justify-between mb-2">
                <span className={`px-2 py-0.5 rounded text-[10px] font-mono uppercase font-bold tracking-wider ${
                  model.model_type === 'trained' ? 'bg-emerald-950/60 text-emerald-400 border border-emerald-500/40' :
                  model.model_type === 'experimental' ? 'bg-amber-950/60 text-amber-400 border border-amber-500/40' :
                  'bg-soc-secondary text-soc-accent border border-soc-accent/40'
                }`}>
                  {model.model_type.replace('_', ' ')}
                </span>
                <span className="text-xs font-mono text-soc-dim">v{model.version}</span>
              </div>

              <h3 className="text-sm font-bold font-mono text-soc-text mb-1">{model.name}</h3>
              <div className="flex items-center justify-between text-xs font-mono text-soc-muted mt-3 pt-2 border-t border-soc-border/50">
                <span>F1-Score: <strong className="text-soc-accent font-bold">{model.f1_score}%</strong></span>
                <span>Latency: <strong className="text-soc-text">{model.inference_latency_ms}ms</strong></span>
              </div>
            </div>
          );
        })}
      </div>

      {currentModel && (
        <>
          {/* Detailed Active Model Metrics */}
          <div className="grid grid-cols-1 lg:grid-cols-4 gap-4">
            <div className="bg-soc-card border border-soc-border rounded-lg p-4 text-center">
              <span className="text-[11px] font-mono text-soc-dim uppercase">Precision (True Positives)</span>
              <div className="text-2xl font-bold font-mono text-emerald-400 mt-1">
                {currentModel.precision}%
              </div>
              <span className="text-[10px] text-soc-dim font-mono">Dataset samples: {currentModel.dataset_samples.toLocaleString()}</span>
            </div>

            <div className="bg-soc-card border border-soc-border rounded-lg p-4 text-center">
              <span className="text-[11px] font-mono text-soc-dim uppercase">Recall (Detection Coverage)</span>
              <div className="text-2xl font-bold font-mono text-emerald-400 mt-1">
                {currentModel.recall}%
              </div>
              <span className="text-[10px] text-soc-dim font-mono">Zero-day anomaly catch rate</span>
            </div>

            <div className="bg-soc-card border border-soc-border rounded-lg p-4 text-center">
              <span className="text-[11px] font-mono text-soc-dim uppercase">F1-Score (Harmonic Mean)</span>
              <div className="text-2xl font-bold font-mono text-soc-accent mt-1">
                {currentModel.f1_score}%
              </div>
              <span className="text-[10px] text-soc-dim font-mono">Balanced accuracy</span>
            </div>

            <div className="bg-soc-card border border-soc-border rounded-lg p-4 text-center">
              <span className="text-[11px] font-mono text-soc-dim uppercase">False Positive Rate</span>
              <div className="text-2xl font-bold font-mono text-amber-400 mt-1">
                {currentModel.false_positive_rate}%
              </div>
              <span className="text-[10px] text-soc-dim font-mono">Critical SOC Alert Fatigue Threshold</span>
            </div>
          </div>

          {/* Confusion Matrix & Feature Explainability Grid */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Confusion Matrix */}
            <div className="bg-soc-card border border-soc-border rounded-lg p-5">
              <h3 className="text-sm font-bold font-mono tracking-wide text-soc-text mb-4 flex items-center gap-2">
                <Target className="w-4 h-4 text-soc-accent" />
                CONFUSION MATRIX (EVALUATION SPLIT)
              </h3>

              <div className="grid grid-cols-2 gap-3 font-mono text-center">
                <div className="bg-emerald-950/30 border border-emerald-500/40 p-4 rounded">
                  <span className="text-[11px] text-emerald-400 uppercase block font-bold">True Positive (TP)</span>
                  <div className="text-2xl font-bold text-soc-text mt-1">
                    {currentModel.confusion_matrix.tp.toLocaleString()}
                  </div>
                  <span className="text-[10px] text-soc-dim">Attacks Correctly Flagged</span>
                </div>

                <div className="bg-rose-950/30 border border-rose-500/40 p-4 rounded">
                  <span className="text-[11px] text-rose-400 uppercase block font-bold">False Positive (FP)</span>
                  <div className="text-2xl font-bold text-rose-400 mt-1">
                    {currentModel.confusion_matrix.fp}
                  </div>
                  <span className="text-[10px] text-soc-dim">Benign Flagged as Attack</span>
                </div>

                <div className="bg-amber-950/30 border border-amber-500/40 p-4 rounded">
                  <span className="text-[11px] text-amber-400 uppercase block font-bold">False Negative (FN)</span>
                  <div className="text-2xl font-bold text-amber-400 mt-1">
                    {currentModel.confusion_matrix.fn}
                  </div>
                  <span className="text-[10px] text-soc-dim">Missed Attack Vectors</span>
                </div>

                <div className="bg-emerald-950/30 border border-emerald-500/40 p-4 rounded">
                  <span className="text-[11px] text-emerald-400 uppercase block font-bold">True Negative (TN)</span>
                  <div className="text-2xl font-bold text-soc-text mt-1">
                    {currentModel.confusion_matrix.tn.toLocaleString()}
                  </div>
                  <span className="text-[10px] text-soc-dim">Benign Telemetry Verified</span>
                </div>
              </div>
            </div>

            {/* Feature Importance / SHAP Explainer */}
            <div className="bg-soc-card border border-soc-border rounded-lg p-5">
              <h3 className="text-sm font-bold font-mono tracking-wide text-soc-text mb-4 flex items-center gap-2">
                <Sliders className="w-4 h-4 text-soc-accent2" />
                EXPLAINABLE AI: FEATURE IMPORTANCE WEIGHTS
              </h3>

              <div className="space-y-3 font-mono text-xs">
                {currentModel.features_importance.map((f: any) => (
                  <div key={f.feature} className="space-y-1">
                    <div className="flex justify-between">
                      <span className="text-soc-muted">{f.feature}</span>
                      <span className="text-soc-accent2 font-bold">{Math.round(f.importance * 100)}%</span>
                    </div>
                    <div className="w-full bg-soc-secondary h-2 rounded-full overflow-hidden">
                      <div
                        className="bg-gradient-to-r from-soc-accent2 to-sky-400 h-full rounded-full"
                        style={{ width: `${Math.round(f.importance * 100)}%` }}
                      />
                    </div>
                  </div>
                ))}
              </div>

              <div className="mt-4 p-3 bg-soc-secondary/70 border border-soc-border rounded text-[11px] text-soc-dim font-sans leading-relaxed">
                <strong>Inference Rationale:</strong> The model evaluates payload entropy, connection velocity, and authentication failure bursts to generate an explainable anomaly score before deceptive routing triggers.
              </div>
            </div>
          </div>
        </>
      )}
    </div>
  );
};
