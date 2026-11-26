import React, { useState, useEffect } from 'react';
import {
  AlertTriangle,
  ShieldCheck,
  Download,
  CheckCircle2,
  Lock,
  RefreshCw,
  FileText,
  Search,
  Filter,
  AlertOctagon,
  ChevronRight,
  ShieldAlert,
} from 'lucide-react';
import { Incident } from '../types';
import { SeverityBadge } from '../components/common/SeverityBadge';
import { api } from '../services/api';

export const IncidentResponse: React.FC = () => {
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [loading, setLoading] = useState(true);
  const [selectedIncident, setSelectedIncident] = useState<Incident | null>(null);
  const [adminApproval, setAdminApproval] = useState(false);
  const [containmentAction, setContainmentAction] = useState('isolate_ip');
  const [actionNotice, setActionNotice] = useState<string | null>(null);

  const fetchIncidents = async () => {
    try {
      setLoading(true);
      const res = await api.getIncidents();
      setIncidents(res.incidents || []);
      if (res.incidents && res.incidents.length > 0 && !selectedIncident) {
        setSelectedIncident(res.incidents[0]);
      }
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchIncidents();
  }, []);

  const handleApplyContainment = async () => {
    if (!selectedIncident) return;
    if (!adminApproval) {
      setActionNotice('Administrator Approval is strictly required for disruptive containment actions.');
      return;
    }

    try {
      setActionNotice(`Executing containment action: ${containmentAction}...`);
      await api.applyContainment(selectedIncident.id, containmentAction, true);
      await fetchIncidents();
      setActionNotice(`Containment executed successfully on ${selectedIncident.source_ip}.`);
      setAdminApproval(false);
      setTimeout(() => setActionNotice(null), 4000);
    } catch (err: any) {
      setActionNotice(`Containment failed: ${err.message}`);
    }
  };

  const handleExportJSON = () => {
    if (!selectedIncident) return;
    const dataStr = 'data:text/json;charset=utf-8,' + encodeURIComponent(JSON.stringify(selectedIncident, null, 2));
    const downloadAnchor = document.createElement('a');
    downloadAnchor.setAttribute('href', dataStr);
    downloadAnchor.setAttribute('download', `${selectedIncident.incident_number}_Incident_Report.json`);
    document.body.appendChild(downloadAnchor);
    downloadAnchor.click();
    downloadAnchor.remove();
  };

  const handleExportPDF = () => {
    // In SOC frontend, opens formatted print dialog as PDF report
    window.print();
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 border-b border-soc-border pb-4">
        <div>
          <h1 className="text-xl font-bold font-mono tracking-wide text-soc-text flex items-center gap-2">
            <AlertTriangle className="w-5 h-5 text-rose-400" />
            INCIDENT RESPONSE & DISRUPTIVE CONTAINMENT WORKSPACE
          </h1>
          <p className="text-xs text-soc-muted mt-0.5">
            Forensic Triage, Playbook Execution, Admin Approvals & Standardized Compliance Export
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={fetchIncidents}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-soc-card border border-soc-border hover:bg-soc-hover text-soc-muted hover:text-soc-text rounded text-xs font-mono transition-colors"
          >
            <RefreshCw className="w-3.5 h-3.5" /> Refresh Incidents
          </button>
        </div>
      </div>

      {actionNotice && (
        <div className="p-3 bg-soc-card border border-amber-500/40 rounded text-xs font-mono text-amber-300 flex items-center gap-2">
          <AlertOctagon className="w-4 h-4 shrink-0" />
          <span>{actionNotice}</span>
        </div>
      )}

      {/* Main Grid: Incidents List & Deep Investigation Workspace */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Incidents List (1 col) */}
        <div className="space-y-3">
          <h3 className="text-xs font-bold font-mono tracking-wider uppercase text-soc-dim">
            Active Incidents Queue ({incidents.length})
          </h3>

          <div className="space-y-2">
            {incidents.map((inc) => {
              const isSelected = selectedIncident?.id === inc.id;
              return (
                <div
                  key={inc.id}
                  onClick={() => setSelectedIncident(inc)}
                  className={`cursor-pointer bg-soc-card border rounded-lg p-3.5 transition-all duration-200 ${
                    isSelected ? 'bg-soc-elevated border-soc-accent shadow-soc-glow' : 'border-soc-border hover:border-soc-border/80'
                  }`}
                >
                  <div className="flex items-center justify-between mb-1.5">
                    <span className="text-xs font-mono font-bold text-soc-accent">
                      {inc.incident_number}
                    </span>
                    <SeverityBadge severity={inc.severity} size="sm" />
                  </div>

                  <h4 className="text-xs font-bold text-soc-text font-sans mb-1 leading-snug">
                    {inc.title}
                  </h4>

                  <div className="flex items-center justify-between text-[11px] font-mono text-soc-dim mt-2 pt-2 border-t border-soc-border/40">
                    <span>IP: {inc.source_ip}</span>
                    <span className="uppercase text-emerald-400 font-bold">{inc.status}</span>
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Incident Investigation Workspace (2 cols) */}
        <div className="lg:col-span-2 bg-soc-card border border-soc-border rounded-lg p-5 font-sans space-y-5">
          {selectedIncident ? (
            <>
              {/* Incident Header & Export Actions */}
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-soc-border pb-4">
                <div>
                  <div className="flex items-center gap-2 mb-1">
                    <span className="text-xs font-mono font-bold text-soc-accent">
                      {selectedIncident.incident_number}
                    </span>
                    <SeverityBadge severity={selectedIncident.severity} size="sm" />
                    <span className="text-xs font-mono px-2 py-0.5 rounded bg-soc-secondary border border-soc-border text-soc-muted uppercase">
                      STATUS: {selectedIncident.status}
                    </span>
                  </div>
                  <h2 className="text-base font-bold text-soc-text font-mono">
                    {selectedIncident.title}
                  </h2>
                </div>

                {/* Export Buttons */}
                <div className="flex items-center gap-2 font-mono text-xs">
                  <button
                    onClick={handleExportJSON}
                    className="flex items-center gap-1.5 px-3 py-1.5 rounded bg-soc-secondary border border-soc-border hover:bg-soc-hover text-soc-text transition-colors"
                  >
                    <Download className="w-3.5 h-3.5" /> Export JSON
                  </button>
                  <button
                    onClick={handleExportPDF}
                    className="flex items-center gap-1.5 px-3 py-1.5 rounded bg-soc-accent/10 border border-soc-accent/40 hover:bg-soc-accent/20 text-soc-accent transition-colors"
                  >
                    <FileText className="w-3.5 h-3.5" /> Export PDF
                  </button>
                </div>
              </div>

              {/* Incident Overview Metadata */}
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 bg-soc-secondary p-3.5 rounded border border-soc-border font-mono text-xs">
                <div>
                  <span className="text-soc-dim text-[10px] block">SOURCE IP</span>
                  <span className="text-rose-400 font-bold">{selectedIncident.source_ip}</span>
                </div>
                <div>
                  <span className="text-soc-dim text-[10px] block">AFFECTED HONEYPOT</span>
                  <span className="text-soc-accent font-bold">{selectedIncident.affected_honeypot}</span>
                </div>
                <div>
                  <span className="text-soc-dim text-[10px] block">TIMESTAMP</span>
                  <span className="text-soc-muted">{selectedIncident.created_at}</span>
                </div>
                <div>
                  <span className="text-soc-dim text-[10px] block">SERVICE VECTOR</span>
                  <span className="text-soc-text">{selectedIncident.service}</span>
                </div>
              </div>

              {/* Detection Explanation & Incident Rationale */}
              <div>
                <h4 className="text-xs font-bold font-mono uppercase tracking-wider text-soc-dim mb-2">
                  Detection Explanation & Threat Evidence
                </h4>
                <p className="text-xs text-soc-muted leading-relaxed bg-soc-secondary/50 p-3 rounded border border-soc-border font-mono">
                  {selectedIncident.detection_explanation}
                </p>
              </div>

              {/* Recommended Playbook Actions */}
              <div>
                <h4 className="text-xs font-bold font-mono uppercase tracking-wider text-soc-dim mb-2">
                  Recommended Response Playbook Actions
                </h4>
                <div className="space-y-1.5">
                  {selectedIncident.recommended_actions.map((act, i) => (
                    <div key={i} className="flex items-center gap-2 p-2 rounded bg-soc-elevated/70 border border-soc-border text-xs font-mono text-soc-text">
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                      <span>{act}</span>
                    </div>
                  ))}
                </div>
              </div>

              {/* Disruptive Containment Control (Requires Admin Approval) */}
              <div className="bg-rose-950/20 border border-rose-500/30 rounded-lg p-4 space-y-3 font-sans">
                <div className="flex items-center gap-2">
                  <Lock className="w-4 h-4 text-rose-400" />
                  <h4 className="text-xs font-bold font-mono uppercase tracking-wider text-rose-400">
                    Disruptive Containment Action Panel
                  </h4>
                </div>
                <p className="text-xs text-soc-muted">
                  Executing disruptive containment drops active connections, rewires routing tables, or adds network firewall bans.
                </p>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 font-mono text-xs">
                  <div>
                    <label className="text-[11px] text-soc-dim block mb-1">CONTAINMENT ACTION</label>
                    <select
                      value={containmentAction}
                      onChange={(e) => setContainmentAction(e.target.value)}
                      className="w-full bg-soc-secondary border border-soc-border rounded p-2 text-soc-text focus:outline-none focus:border-soc-accent"
                    >
                      <option value="isolate_ip">Isolate Source IP (Drop TCP handshakes)</option>
                      <option value="tarpit_quarantine">Reroute to Deep Tarpit Quarantine</option>
                      <option value="revoke_session_tokens">Revoke Decoy Session & Invalidate Credentials</option>
                      <option value="iptables_subnet_ban">Deploy Edge Firewall Subnet Ban</option>
                    </select>
                  </div>

                  <div className="flex flex-col justify-end">
                    <label className="flex items-center gap-2 text-xs text-soc-text cursor-pointer select-none mb-2">
                      <input
                        type="checkbox"
                        checked={adminApproval}
                        onChange={(e) => setAdminApproval(e.target.checked)}
                        className="rounded border-soc-border text-soc-accent focus:ring-0 bg-soc-secondary"
                      />
                      <span className="font-mono text-[11px] text-amber-300">
                        Require Administrator Approval Signature
                      </span>
                    </label>

                    <button
                      onClick={handleApplyContainment}
                      disabled={!adminApproval}
                      className={`w-full py-2 px-3 rounded font-mono text-xs flex items-center justify-center gap-2 transition-colors ${
                        adminApproval
                          ? 'bg-rose-600 text-white hover:bg-rose-500 shadow-soc-critical'
                          : 'bg-soc-secondary border border-soc-border text-soc-dim cursor-not-allowed'
                      }`}
                    >
                      <ShieldCheck className="w-3.5 h-3.5" /> Execute Containment
                    </button>
                  </div>
                </div>
              </div>

              {/* Containment Audit History */}
              <div>
                <h4 className="text-xs font-bold font-mono uppercase tracking-wider text-soc-dim mb-2">
                  Containment Execution Audit History
                </h4>
                <div className="divide-y divide-soc-border/50 border border-soc-border rounded bg-soc-secondary/50 font-mono text-xs">
                  {selectedIncident.containment_history.map((c, i) => (
                    <div key={i} className="p-2.5 flex items-center justify-between text-[11px]">
                      <span className="text-soc-text font-medium">{c.action}</span>
                      <span className="text-soc-dim">Admin: {c.admin}</span>
                      <span className="text-emerald-400 font-bold">{c.status}</span>
                      <span className="text-soc-muted">{c.timestamp}</span>
                    </div>
                  ))}
                </div>
              </div>
            </>
          ) : (
            <div className="py-12 text-center text-soc-dim font-mono text-xs">
              Select an incident from the queue to start investigation.
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
