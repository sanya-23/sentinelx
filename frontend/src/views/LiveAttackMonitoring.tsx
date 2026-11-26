import React, { useState, useEffect } from 'react';
import {
  Radio,
  Search,
  Filter,
  Download,
  Terminal,
  ExternalLink,
  ChevronRight,
  X,
  Play,
  Pause,
  RefreshCw,
  Copy,
  Check,
  ShieldAlert,
} from 'lucide-react';
import { AttackEvent, Severity } from '../types';
import { SeverityBadge } from '../components/common/SeverityBadge';
import { api } from '../services/api';
import { wsService } from '../services/websocket';

export const LiveAttackMonitoring: React.FC = () => {
  const [events, setEvents] = useState<AttackEvent[]>([]);
  const [loading, setLoading] = useState(true);
  const [isStreaming, setIsStreaming] = useState(true);
  const [wsConnected, setWsConnected] = useState(wsService.getStatus());
  const [selectedEvent, setSelectedEvent] = useState<AttackEvent | null>(null);
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [serviceFilter, setServiceFilter] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [copied, setCopied] = useState(false);

  const fetchEvents = async () => {
    try {
      const res = await api.getEvents({
        severity: severityFilter === 'all' ? undefined : severityFilter,
        service: serviceFilter === 'all' ? undefined : serviceFilter,
        query: searchQuery || undefined,
        limit: 50,
      });
      setEvents(res.events || []);
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchEvents();
  }, [severityFilter, serviceFilter]);

  // WebSocket Live Real-Time Push Subscription with Automatic Deduplication
  useEffect(() => {
    const unsubStatus = wsService.subscribeStatus((connected) => {
      setWsConnected(connected);
    });

    const unsubEvents = wsService.subscribeEvents((newEvent: AttackEvent) => {
      if (!isStreaming) return;
      setEvents((prev) => {
        // Prevent duplicate events
        if (prev.some((e) => e.id === newEvent.id)) return prev;
        return [newEvent, ...prev.slice(0, 99)];
      });
    });

    return () => {
      unsubStatus();
      unsubEvents();
    };
  }, [isStreaming]);

  // Polling fallback only active if WebSocket is disconnected
  useEffect(() => {
    if (!isStreaming || wsConnected) return;
    const interval = setInterval(fetchEvents, 5000);
    return () => clearInterval(interval);
  }, [isStreaming, wsConnected, severityFilter, serviceFilter, searchQuery]);

  const handleCopyRaw = (text: string) => {
    navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const filteredEvents = events.filter((e) => {
    if (!searchQuery) return true;
    const q = searchQuery.toLowerCase();
    return (
      e.source_ip.toLowerCase().includes(q) ||
      e.targeted_honeypot.toLowerCase().includes(q) ||
      e.service.toLowerCase().includes(q) ||
      e.event_type.toLowerCase().includes(q) ||
      e.session_id.toLowerCase().includes(q)
    );
  });

  return (
    <div className="space-y-4">
      {/* Stream Controls Bar */}
      <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-3 bg-soc-card border border-soc-border rounded-lg p-3.5">
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-2">
            <Radio className={`w-4 h-4 ${isStreaming ? 'text-rose-500 animate-pulse' : 'text-soc-dim'}`} />
            <h2 className="text-sm font-bold font-mono tracking-wider text-soc-text">
              REAL-TIME ATTACK TELEMETRY STREAM
            </h2>
          </div>
          <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-soc-elevated text-soc-muted border border-soc-border">
            {filteredEvents.length} Captured Packets
          </span>
          <span className={`text-[10px] font-mono px-2 py-0.5 rounded border flex items-center gap-1.5 ${
            wsConnected 
              ? 'bg-emerald-950/50 text-emerald-400 border-emerald-500/40' 
              : 'bg-amber-950/50 text-amber-400 border-amber-500/40'
          }`}>
            <span className={`w-1.5 h-1.5 rounded-full ${wsConnected ? 'bg-emerald-400 animate-pulse' : 'bg-amber-400'}`} />
            {wsConnected ? 'WS: LIVE' : 'WS: FALLBACK'}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2 w-full md:w-auto">
          {/* Pause/Resume Stream */}
          <button
            onClick={() => setIsStreaming(!isStreaming)}
            className={`flex items-center gap-1.5 px-3 py-1.5 rounded text-xs font-mono border transition-colors ${
              isStreaming
                ? 'bg-amber-950/40 border-amber-500/40 text-amber-400 hover:bg-amber-900/40'
                : 'bg-emerald-950/40 border-emerald-500/40 text-emerald-400 hover:bg-emerald-900/40'
            }`}
          >
            {isStreaming ? (
              <>
                <Pause className="w-3.5 h-3.5" /> Pause Stream
              </>
            ) : (
              <>
                <Play className="w-3.5 h-3.5" /> Resume Stream
              </>
            )}
          </button>

          {/* Severity Filter */}
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="bg-soc-secondary border border-soc-border text-xs text-soc-text rounded px-2.5 py-1.5 font-mono focus:outline-none focus:border-soc-accent"
          >
            <option value="all">Severity: All</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="info">Info</option>
          </select>

          {/* Service Filter */}
          <select
            value={serviceFilter}
            onChange={(e) => setServiceFilter(e.target.value)}
            className="bg-soc-secondary border border-soc-border text-xs text-soc-text rounded px-2.5 py-1.5 font-mono focus:outline-none focus:border-soc-accent"
          >
            <option value="all">Service: All</option>
            <option value="SSH">SSH (Cowrie)</option>
            <option value="HTTP">HTTP (Dionaea)</option>
            <option value="RDP">RDP Decoy</option>
            <option value="Database">PostgreSQL / Redis</option>
            <option value="SMB">SMB / Conpot</option>
          </select>

          {/* Search Box */}
          <div className="relative">
            <Search className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2 text-soc-dim" />
            <input
              type="text"
              placeholder="Filter IP or session..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="bg-soc-secondary border border-soc-border rounded pl-8 pr-3 py-1.5 text-xs text-soc-text placeholder-soc-dim font-mono focus:outline-none focus:border-soc-accent w-40"
            />
          </div>
        </div>
      </div>

      {/* Live Stream Table */}
      <div className="bg-soc-card border border-soc-border rounded-lg overflow-hidden shadow-soc">
        <div className="overflow-x-auto">
          <table className="w-full text-left font-mono text-xs">
            <thead className="bg-soc-secondary border-b border-soc-border text-soc-dim text-[11px] uppercase tracking-wider">
              <tr>
                <th className="py-2.5 px-3">Timestamp</th>
                <th className="py-2.5 px-3">Severity</th>
                <th className="py-2.5 px-3">Provenance</th>
                <th className="py-2.5 px-3">Source IP</th>
                <th className="py-2.5 px-3">Target Honeypot</th>
                <th className="py-2.5 px-3">Service</th>
                <th className="py-2.5 px-3">Event Vector</th>
                <th className="py-2.5 px-3">Session ID</th>
                <th className="py-2.5 px-3 text-right">Evidence</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border/50">
              {loading && events.length === 0 ? (
                <tr>
                  <td colSpan={9} className="py-12 text-center text-soc-dim">
                    <RefreshCw className="w-5 h-5 animate-spin mx-auto mb-2 text-soc-accent" />
                    Connecting to live telemetry socket...
                  </td>
                </tr>
              ) : filteredEvents.length === 0 ? (
                <tr>
                  <td colSpan={9} className="py-12 text-center text-soc-dim">
                    No attack events matching current filter parameters.
                  </td>
                </tr>
              ) : (
                filteredEvents.map((evt) => {
                  const isSelected = selectedEvent?.id === evt.id;
                  return (
                    <tr
                      key={evt.id}
                      onClick={() => setSelectedEvent(evt)}
                      className={`cursor-pointer transition-colors hover:bg-soc-hover ${
                        isSelected ? 'bg-soc-elevated border-l-2 border-soc-accent' : ''
                      } ${
                        evt.severity === 'critical' ? 'bg-rose-950/10' :
                        evt.severity === 'high' ? 'bg-amber-950/10' : ''
                      }`}
                    >
                      <td className="py-2 px-3 text-soc-muted whitespace-nowrap">{evt.timestamp}</td>
                      <td className="py-2 px-3 whitespace-nowrap">
                        <SeverityBadge severity={evt.severity} size="sm" />
                      </td>
                      <td className="py-2 px-3 whitespace-nowrap">
                        <span className={`px-1.5 py-0.5 text-[9px] rounded border font-mono font-bold ${
                          evt.collection_tier === 'LIVE_SENSOR' ? 'text-cyan-400 bg-cyan-950/60 border-cyan-700/60' :
                          evt.collection_tier === 'LIVE_HONEYPOT' ? 'text-emerald-400 bg-emerald-950/60 border-emerald-700/60' :
                          evt.collection_tier === 'GENERATED_TRAFFIC' ? 'text-purple-400 bg-purple-950/60 border-purple-700/60' :
                          evt.collection_tier === 'REPLAYED_LOG' ? 'text-amber-400 bg-amber-950/60 border-amber-700/60' :
                          'text-soc-muted bg-soc-secondary border-soc-border'
                        }`}>
                          {evt.collection_tier || 'LIVE_HONEYPOT'}
                        </span>
                      </td>
                      <td className="py-2 px-3 text-soc-text font-bold whitespace-nowrap">
                        {evt.source_ip}
                        {evt.source_country && (
                          <span className="text-[10px] text-soc-dim ml-1.5 font-normal">
                            ({evt.source_country})
                          </span>
                        )}
                      </td>
                      <td className="py-2 px-3 text-soc-accent whitespace-nowrap">{evt.targeted_honeypot}</td>
                      <td className="py-2 px-3 text-soc-muted whitespace-nowrap">{evt.service}</td>
                      <td className="py-2 px-3 text-soc-text truncate max-w-xs">{evt.event_type}</td>
                      <td className="py-2 px-3 text-soc-dim text-[11px] truncate max-w-[120px]">
                        {evt.session_id}
                      </td>
                      <td className="py-2 px-3 text-right whitespace-nowrap">
                        <button
                          onClick={(e) => {
                            e.stopPropagation();
                            setSelectedEvent(evt);
                          }}
                          className="px-2 py-0.5 bg-soc-secondary border border-soc-border hover:border-soc-accent/50 text-[10px] text-soc-accent rounded inline-flex items-center gap-1"
                        >
                          Payload <ChevronRight className="w-3 h-3" />
                        </button>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* EVENT DETAIL & RAW EVIDENCE DRAWER */}
      {selectedEvent && (
        <div className="fixed inset-y-0 right-0 w-full sm:w-[480px] bg-soc-secondary border-l border-soc-border z-50 p-5 overflow-y-auto shadow-2xl flex flex-col font-sans">
          <div className="flex items-center justify-between border-b border-soc-border pb-3 mb-4">
            <div className="flex items-center gap-2">
              <Terminal className="w-4 h-4 text-soc-accent" />
              <h3 className="text-sm font-bold font-mono tracking-wide text-soc-text">
                RAW EVENT EVIDENCE INSPECTION
              </h3>
            </div>
            <button
              onClick={() => setSelectedEvent(null)}
              className="p-1 rounded text-soc-muted hover:text-soc-text hover:bg-soc-card transition-colors"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          <div className="space-y-4 flex-1 font-mono text-xs">
            {/* Header Metadata */}
            <div className="bg-soc-card p-3 rounded border border-soc-border space-y-2">
              <div className="flex justify-between items-center">
                <span className="text-soc-dim text-[11px]">EVENT ID:</span>
                <span className="text-soc-text font-bold">{selectedEvent.id}</span>
              </div>
              <div className="flex justify-between items-center">
                <span className="text-soc-dim text-[11px]">SEVERITY:</span>
                <SeverityBadge severity={selectedEvent.severity} size="sm" />
              </div>
              <div className="flex justify-between items-center">
                <span className="text-soc-dim text-[11px]">ATTACKER IP:</span>
                <span className="text-rose-400 font-bold">{selectedEvent.source_ip}</span>
              </div>
              <div className="flex justify-between items-center">
                <span className="text-soc-dim text-[11px]">TARGET HONEYPOT:</span>
                <span className="text-soc-accent">{selectedEvent.targeted_honeypot}</span>
              </div>
              <div className="flex justify-between items-center">
                <span className="text-soc-dim text-[11px]">SERVICE / PORT:</span>
                <span className="text-soc-text">{selectedEvent.service} ({selectedEvent.port || 22})</span>
              </div>
              <div className="flex justify-between items-center">
                <span className="text-soc-dim text-[11px]">TIMESTAMP:</span>
                <span className="text-soc-muted">{selectedEvent.timestamp}</span>
              </div>
              <div className="flex justify-between items-center">
                <span className="text-soc-dim text-[11px]">SESSION ID:</span>
                <span className="text-soc-text truncate max-w-[200px]">{selectedEvent.session_id}</span>
              </div>
            </div>

            {/* MITRE Technique Reference */}
            {selectedEvent.mitre_technique && (
              <div className="bg-soc-elevated p-3 rounded border border-soc-border">
                <span className="text-soc-dim text-[10px] block mb-1">MITRE ATT&CK REFERENCE:</span>
                <span className="text-amber-400 font-bold">{selectedEvent.mitre_technique}</span>
              </div>
            )}

            {/* Raw Payload Terminal Viewer */}
            <div>
              <div className="flex items-center justify-between mb-1.5">
                <span className="text-soc-muted font-bold text-[11px] uppercase tracking-wider">
                  Ingested Payload / Network Packet
                </span>
                <button
                  onClick={() => handleCopyRaw(selectedEvent.raw_payload || '')}
                  className="flex items-center gap-1 text-[10px] text-soc-accent hover:underline"
                >
                  {copied ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                  {copied ? 'Copied' : 'Copy Payload'}
                </button>
              </div>

              <div className="bg-black/80 rounded p-3 border border-soc-border text-emerald-400 overflow-x-auto text-[11px] leading-relaxed max-h-60">
                <pre>{selectedEvent.raw_payload || 'No raw payload binary captured for this handshake.'}</pre>
              </div>
            </div>

            {/* Response Action Drawer Trigger */}
            <div className="pt-4 border-t border-soc-border flex items-center justify-end gap-2">
              <button
                onClick={() => setSelectedEvent(null)}
                className="px-3 py-1.5 bg-soc-card border border-soc-border hover:bg-soc-hover text-soc-muted rounded"
              >
                Close Drawer
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
