import React, { useState, useEffect } from 'react';
import {
  Globe,
  ShieldAlert,
  Search,
  ExternalLink,
  Activity,
  CheckCircle2,
  AlertTriangle,
  RefreshCw,
  Database,
  Info,
  Download,
} from 'lucide-react';
import { api } from '../services/api';

export const ThreatIntelligence: React.FC = () => {
  const [intel, setIntel] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [selectedSource, setSelectedSource] = useState<any>(null);
  const [searchIP, setSearchIP] = useState('');
  const [exportingSTIX, setExportingSTIX] = useState(false);

  const handleExportSTIX = async () => {
    try {
      setExportingSTIX(true);
      const bundle = await api.exportSTIXBundle();
      const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `sentinelx-stix2.1-bundle-${new Date().toISOString().slice(0, 10)}.json`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
    } catch (err: any) {
      alert(`STIX Export failed: ${err.message}`);
    } finally {
      setExportingSTIX(false);
    }
  };

  const fetchThreatIntel = async () => {
    try {
      setLoading(false);
      const res = await api.getThreatIntel();
      setIntel(res);
      if (res.topSources && res.topSources.length > 0 && !selectedSource) {
        setSelectedSource(res.topSources[0]);
      }
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchThreatIntel();
  }, []);

  const {
    globalActivity = [],
    categories = [],
    topSources = [],
    enrichmentStatus = [],
  } = intel || {};

  const filteredSources = topSources.filter((s: any) =>
    !searchIP || s.ip.toLowerCase().includes(searchIP.toLowerCase()) || s.country.toLowerCase().includes(searchIP.toLowerCase())
  );

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 border-b border-soc-border pb-4">
        <div>
          <h1 className="text-xl font-bold font-mono tracking-wide text-soc-text flex items-center gap-2">
            <Globe className="w-5 h-5 text-soc-accent" />
            GLOBAL THREAT INTELLIGENCE & REPUTATION PLATFORM
          </h1>
          <p className="text-xs text-soc-muted mt-0.5">
            Geographic Aggregation, Cross-Feed Enrichment & IOC Attribution
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={handleExportSTIX}
            disabled={exportingSTIX}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-soc-card border border-soc-accent/40 hover:bg-soc-hover text-soc-accent rounded text-xs font-mono transition-colors disabled:opacity-50"
            title="Download OASIS STIX 2.1 Threat Intelligence JSON Bundle"
          >
            <Download className="w-3.5 h-3.5" /> {exportingSTIX ? 'Exporting...' : 'Export STIX 2.1'}
          </button>
          <button
            onClick={fetchThreatIntel}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-soc-card border border-soc-border hover:bg-soc-hover text-soc-muted hover:text-soc-text rounded text-xs font-mono transition-colors"
          >
            <RefreshCw className="w-3.5 h-3.5" /> Sync Threat Feeds
          </button>
        </div>
      </div>

      {/* External Intelligence Enrichment Status Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
        {enrichmentStatus.map((feed: any) => (
          <div key={feed.feed} className="bg-soc-card border border-soc-border rounded-lg p-3">
            <div className="flex items-center justify-between mb-1.5">
              <span className="text-xs font-semibold font-mono text-soc-text">{feed.feed}</span>
              <span className="flex items-center gap-1 text-[10px] font-mono text-emerald-400">
                <CheckCircle2 className="w-3 h-3 text-emerald-400" />
                {feed.status}
              </span>
            </div>
            <div className="flex items-baseline justify-between text-xs font-mono">
              <span className="text-soc-dim text-[11px]">Enriched IOCs:</span>
              <span className="text-soc-accent font-bold">{feed.indicators.toLocaleString()}</span>
            </div>
            <div className="text-[10px] font-mono text-soc-dim mt-1">
              Last Sync: {feed.last_sync}
            </div>
          </div>
        ))}
      </div>

      {/* Main Grid: Geo Activity / Top Sources / Detail Panel */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Left Column: Geographic Distribution & Categories (2 Cols) */}
        <div className="lg:col-span-2 space-y-6">
          {/* Geo Aggregation Display */}
          <div className="bg-soc-card border border-soc-border rounded-lg p-4">
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-sm font-semibold tracking-wide text-soc-text flex items-center gap-2">
                <Activity className="w-4 h-4 text-soc-accent" />
                GLOBAL ATTACK ORIGIN DISTRIBUTION
              </h3>
              <span className="text-[10px] font-mono bg-soc-elevated text-soc-dim px-2 py-0.5 rounded border border-soc-border">
                APPROXIMATE GEO-IP (NO ATTRIBUTION)
              </span>
            </div>

            <div className="space-y-3 pt-2">
              {globalActivity.map((geo: any) => {
                const maxAttacks = Math.max(...globalActivity.map((g: any) => g.attacks), 1);
                const pct = Math.round((geo.attacks / maxAttacks) * 100);
                return (
                  <div key={geo.code} className="space-y-1">
                    <div className="flex justify-between text-xs font-mono">
                      <span className="text-soc-text flex items-center gap-2 font-medium">
                        <span className="w-6 text-[10px] text-soc-dim font-bold">{geo.code}</span>
                        {geo.country}
                      </span>
                      <span className="text-soc-accent font-bold">{geo.attacks} Events</span>
                    </div>
                    <div className="w-full bg-soc-elevated h-2 rounded-full overflow-hidden">
                      <div
                        className="bg-gradient-to-r from-soc-accent to-indigo-500 h-full rounded-full transition-all duration-500"
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Top Observed Malicious Source Addresses Table */}
          <div className="bg-soc-card border border-soc-border rounded-lg p-4">
            <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-2 mb-3">
              <h3 className="text-sm font-semibold tracking-wide text-soc-text">
                TOP OBSERVED SOURCE ADDRESSES
              </h3>
              <div className="relative w-full sm:w-56">
                <Search className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2 text-soc-dim" />
                <input
                  type="text"
                  placeholder="Filter source IP..."
                  value={searchIP}
                  onChange={(e) => setSearchIP(e.target.value)}
                  className="w-full bg-soc-secondary border border-soc-border rounded pl-8 pr-3 py-1 text-xs text-soc-text font-mono focus:outline-none focus:border-soc-accent"
                />
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left font-mono text-xs">
                <thead className="bg-soc-secondary text-soc-dim text-[11px] uppercase tracking-wider">
                  <tr>
                    <th className="py-2 px-3">IP Address</th>
                    <th className="py-2 px-3">Country</th>
                    <th className="py-2 px-3">Attacks</th>
                    <th className="py-2 px-3">Reputation</th>
                    <th className="py-2 px-3">Risk Score</th>
                    <th className="py-2 px-3 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-soc-border/50">
                  {filteredSources.map((src: any) => {
                    const isSelected = selectedSource?.ip === src.ip;
                    return (
                      <tr
                        key={src.ip}
                        onClick={() => setSelectedSource(src)}
                        className={`cursor-pointer hover:bg-soc-hover transition-colors ${
                          isSelected ? 'bg-soc-elevated border-l-2 border-soc-accent' : ''
                        }`}
                      >
                        <td className="py-2 px-3 text-soc-text font-bold">{src.ip}</td>
                        <td className="py-2 px-3 text-soc-muted">{src.country}</td>
                        <td className="py-2 px-3 text-soc-accent">{src.attacks}</td>
                        <td className="py-2 px-3">
                          <span className={`px-1.5 py-0.5 rounded text-[10px] ${
                            src.reputation === 'Malicious' ? 'bg-rose-950/50 text-rose-400 border border-rose-500/40' :
                            'bg-amber-950/50 text-amber-400 border border-amber-500/40'
                          }`}>
                            {src.reputation}
                          </span>
                        </td>
                        <td className="py-2 px-3">
                          <span className="font-bold text-rose-400">{src.risk_score}/100</span>
                        </td>
                        <td className="py-2 px-3 text-right">
                          <button
                            onClick={(e) => {
                              e.stopPropagation();
                              setSelectedSource(src);
                            }}
                            className="text-xs text-soc-accent hover:underline font-mono"
                          >
                            Inspect
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </div>

        {/* Right Column: Selected Indicator Detail Side Panel (1 Col) */}
        <div className="bg-soc-card border border-soc-border rounded-lg p-5 flex flex-col font-sans">
          <div className="border-b border-soc-border pb-3 mb-4 flex items-center justify-between">
            <h3 className="text-sm font-bold font-mono tracking-wide text-soc-text flex items-center gap-2">
              <Info className="w-4 h-4 text-soc-accent" />
              INDICATOR PROFILE
            </h3>
            {selectedSource && (
              <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-rose-500/20 text-rose-400 border border-rose-500/40">
                SCORE: {selectedSource.risk_score}
              </span>
            )}
          </div>

          {selectedSource ? (
            <div className="space-y-4 flex-1 text-xs font-mono">
              <div className="bg-soc-secondary p-3.5 rounded border border-soc-border space-y-2">
                <div className="flex justify-between">
                  <span className="text-soc-dim">IP INDICATOR:</span>
                  <span className="text-soc-text font-bold">{selectedSource.ip}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-soc-dim">LOCATION:</span>
                  <span className="text-soc-muted">{selectedSource.country}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-soc-dim">ASN / ISP:</span>
                  <span className="text-soc-accent truncate max-w-[150px]">{selectedSource.asn}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-soc-dim">REPUTATION:</span>
                  <span className="text-rose-400 font-bold">{selectedSource.reputation}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-soc-dim">OBSERVED ATTACKS:</span>
                  <span className="text-soc-text font-bold">{selectedSource.attacks} telemetry hits</span>
                </div>
              </div>

              <div>
                <h4 className="text-xs font-bold uppercase tracking-wider text-soc-muted mb-2">
                  Enriched Threat Feeds
                </h4>
                <div className="space-y-2">
                  <div className="p-2.5 rounded bg-soc-elevated border border-soc-border flex items-center justify-between">
                    <span>AbuseIPDB Confidence:</span>
                    <span className="text-rose-400 font-bold">96%</span>
                  </div>
                  <div className="p-2.5 rounded bg-soc-elevated border border-soc-border flex items-center justify-between">
                    <span>AlienVault OTX Pulses:</span>
                    <span className="text-amber-400 font-bold">14 Pulses</span>
                  </div>
                  <div className="p-2.5 rounded bg-soc-elevated border border-soc-border flex items-center justify-between">
                    <span>VirusTotal Detections:</span>
                    <span className="text-rose-400 font-bold">18/72 Engines</span>
                  </div>
                </div>
              </div>

              <div className="p-3 bg-soc-elevated/50 rounded border border-soc-border text-[11px] text-soc-dim font-sans leading-relaxed">
                <strong>SOC Caution:</strong> IP-based indicators represent infrastructure, not verified human identity. IP addresses can be proxy exit nodes, VPN relays, or compromised cloud instances.
              </div>
            </div>
          ) : (
            <div className="py-12 text-center text-soc-dim text-xs font-mono">
              Select an indicator address to view enriched threat data.
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
