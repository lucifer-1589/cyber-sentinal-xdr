import React, { useState, useMemo, useCallback } from "react";
import ReactECharts from "echarts-for-react";
import SeverityBadge from "../shared/SeverityBadge";
import LiveIndicator from "../shared/LiveIndicator";
import { FlowResult, Stats, ATTACK_COLOURS, SEVERITY_COLOUR, fmtBytes, fmtTime } from "../shared/types";

type TimeRange = "1h" | "6h" | "24h" | "all";

function withinRange(ts: string | undefined, range: TimeRange): boolean {
  if (range === "all" || !ts) return true;
  try {
    const iso = ts.replace(" ", "T").replace(/(\.\d{3})\d+$/, "$1");
    const t = new Date(iso).getTime();
    if (isNaN(t)) return true;
    const hoursMs: Record<TimeRange, number> = { "1h": 3_600_000, "6h": 21_600_000, "24h": 86_400_000, "all": 0 };
    return Date.now() - t <= hoursMs[range];
  } catch {
    return true;
  }
}

function Pill({
  label, active, accent, onClick,
}: { label: string; active: boolean; accent: string; onClick: () => void }) {
  return (
    <button
      onClick={onClick}
      style={{
        padding: "4px 11px",
        borderRadius: 20,
        border: active ? `1px solid ${accent}` : "1px solid #1e293b",
        cursor: "pointer",
        background: active ? `${accent}1a` : "#0f172a",
        color: active ? accent : "#475569",
        fontWeight: active ? 700 : 400,
        fontSize: 11,
        transition: "all 0.15s",
        whiteSpace: "nowrap",
      }}
    >
      {label}
    </button>
  );
}

interface Top3 {
  type: string;
  confidence: number;
}

function Top3Tooltip({ top3 }: { top3: Top3[] }) {
  const [open, setOpen] = useState(false);
  if (!top3 || top3.length === 0) return null;
  return (
    <div style={{ position: "relative", display: "inline-block" }}>
      <button
        onMouseEnter={() => setOpen(true)}
        onMouseLeave={() => setOpen(false)}
        style={{
          background: "#334155",
          border: "none",
          color: "#94a3b8",
          borderRadius: 4,
          padding: "2px 8px",
          fontSize: 10,
          cursor: "pointer",
        }}
      >
        top 3 ▾
      </button>
      {open && (
        <div
          style={{
            position: "absolute",
            bottom: "110%",
            left: 0,
            zIndex: 200,
            background: "#0f172a",
            border: "1px solid #334155",
            borderRadius: 8,
            padding: 10,
            minWidth: 180,
            boxShadow: "0 8px 24px rgba(0,0,0,0.6)",
          }}
        >
          {top3.map((t, i) => (
            <div
              key={`${t.type}-${i}`}
              style={{ display: "flex", justifyContent: "space-between", gap: 12, marginBottom: 6 }}
            >
              <span style={{ color: ATTACK_COLOURS[t.type] ?? "#e2e8f0", fontSize: 12 }}>{t.type}</span>
              <span style={{ color: "#64748b", fontSize: 12 }}>{(t.confidence ?? 0).toFixed(1)}%</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

interface NetworkViewProps {
  flows: FlowResult[];
  stats: Stats;
  isMonitoring: boolean;
  timelineData: { time: string; attacks: number; normal: number }[];
  attackTypeData: Record<string, number>;
  severityData: Record<string, number>;
  // Optional Suricata diagnostics from monitoring_status socket event
  monitoringCycle?: number;
  zeroFlowCycles?: number;
  suricataEveExists?: boolean;
  suricataEveBytes?: number;
}

export default function NetworkView({
  flows,
  stats,
  isMonitoring,
  timelineData,
  attackTypeData,
  severityData,
  monitoringCycle,
  zeroFlowCycles,
  suricataEveExists,
  suricataEveBytes,
}: NetworkViewProps) {
  const [activeFilter, setActiveFilter] = useState("ALL");

  // Extended filter state
  const [searchQuery, setSearchQuery] = useState("");
  const [severityFilter, setSeverityFilter] = useState<string>("ALL");
  const [timeRange, setTimeRange] = useState<TimeRange>("all");

  const uniqueAttackTypes = useMemo(
    () => Array.from(new Set(flows.map((f) => f.attack_type))).filter((t) => t && t !== "BENIGN"),
    [flows]
  );

  const clearFilters = useCallback(() => {
    setSearchQuery("");
    setActiveFilter("ALL");
    setSeverityFilter("ALL");
    setTimeRange("all");
  }, []);

  const filteredFlows = useMemo(() => {
    const q = searchQuery.toLowerCase().trim();
    return flows.filter((f) => {
      // attack-type / prediction tab filter
      if (activeFilter !== "ALL") {
        if (activeFilter === "ATTACK" || activeFilter === "NORMAL") {
          if (f.prediction !== activeFilter) return false;
        } else {
          if (f.attack_type !== activeFilter) return false;
        }
      }
      if (severityFilter !== "ALL" && f.severity !== severityFilter) return false;
      if (!withinRange(f.timestamp, timeRange)) return false;
      if (q) {
        const searchable = [f.src_ip, f.dest_ip, f.attack_type, f.protocol]
          .filter(Boolean)
          .join(" ")
          .toLowerCase();
        if (!searchable.includes(q)) return false;
      }
      return true;
    });
  }, [flows, activeFilter, severityFilter, timeRange, searchQuery]);

  const timelineOption = {
    backgroundColor: "transparent",
    tooltip: {
      trigger: "axis",
      backgroundColor: "#1e293b",
      borderColor: "#334155",
      textStyle: { color: "#f1f5f9", fontSize: 12 },
    },
    legend: { data: ["Normal", "Attack"], textStyle: { color: "#64748b", fontSize: 11 }, top: 0 },
    grid: { left: 36, right: 12, top: 28, bottom: 28 },
    xAxis: {
      type: "category",
      data: timelineData.map((d) => d.time),
      axisLabel: { color: "#475569", fontSize: 9, rotate: 30 },
      axisLine: { lineStyle: { color: "#1e293b" } },
    },
    yAxis: {
      type: "value",
      minInterval: 1,
      axisLabel: { color: "#475569", fontSize: 10 },
      splitLine: { lineStyle: { color: "#1e293b" } },
    },
    series: [
      {
        name: "Normal",
        type: "bar",
        stack: "s",
        data: timelineData.map((d) => d.normal),
        itemStyle: { color: "#22c55e" },
      },
      {
        name: "Attack",
        type: "bar",
        stack: "s",
        data: timelineData.map((d) => d.attacks),
        itemStyle: { color: "#ef4444", borderRadius: [4, 4, 0, 0] },
      },
    ],
  };

  const severityOption = {
    backgroundColor: "transparent",
    tooltip: {
      trigger: "item",
      backgroundColor: "#1e293b",
      borderColor: "#334155",
      textStyle: { color: "#f1f5f9" },
    },
    series: [
      {
        type: "pie",
        radius: ["40%", "65%"],
        data:
          Object.keys(severityData).length > 0
            ? Object.entries(severityData).map(([name, value]) => ({
                name,
                value,
                itemStyle: { color: SEVERITY_COLOUR[name] ?? "#6b7280" },
              }))
            : [{ name: "None", value: 1, itemStyle: { color: "#1e293b" } }],
        label: { color: "#64748b", fontSize: 10 },
        itemStyle: { borderRadius: 4, borderWidth: 2, borderColor: "#0a1120" },
      },
    ],
  };

  const panel: React.CSSProperties = {
    background: "var(--bg-card, #1e293b)",
    border: "1px solid var(--border-color, rgba(255,255,255,0.08))",
    borderRadius: 14,
    transition: "background 0.2s ease",
  };

  return (
    <div style={{ padding: 24, display: "flex", flexDirection: "column", gap: 16 }}>
      {/* Header */}
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
        <div>
          <h2 style={{ margin: 0, fontSize: 20, fontWeight: 800, color: "#f1f5f9", letterSpacing: -0.5 }}>
            Network Detection
          </h2>
          <p style={{ margin: "4px 0 0", color: "#475569", fontSize: 13 }}>
            Live flow analysis — 3-stage ML pipeline
          </p>
        </div>
        <LiveIndicator active={isMonitoring} />
      </div>

      {/* Stat strip */}
      <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
        {[
          { label: "Total Flows",  value: stats.total,   accent: "#3b82f6" },
          { label: "Attacks",      value: stats.attacks, accent: "#ef4444" },
          { label: "Normal",       value: stats.normal,  accent: "#22c55e" },
          { label: "Cycles",       value: stats.cycles,  accent: "#8b5cf6" },
          {
            label: "Attack Rate",
            value: stats.total > 0 ? `${((stats.attacks / stats.total) * 100).toFixed(1)}%` : "—",
            accent: "#f59e0b",
          },
        ].map(({ label, value, accent }) => (
          <div
            key={label}
            style={{
              background: "var(--bg-card, #1e293b)",
              border: `1px solid ${accent}33`,
              borderLeft: `4px solid ${accent}`,
              borderRadius: 10,
              padding: "12px 18px",
              flex: 1,
              minWidth: 110,
            }}
          >
            <div style={{ color: "#16a34a", fontSize: 10, fontWeight: 700, textTransform: "uppercase", letterSpacing: 1.5 }}>
              {label}
            </div>
            <div style={{ color: "#f1f5f9", fontSize: 24, fontWeight: 800, marginTop: 2 }}>{value}</div>
          </div>
        ))}
      </div>

      {/* Charts */}
      <div style={{ display: "grid", gridTemplateColumns: "2fr 1fr", gap: 14 }}>
        <div style={{ ...panel, padding: 16 }}>
          <div style={{ fontSize: 11, fontWeight: 700, color: "#475569", letterSpacing: 1, textTransform: "uppercase", marginBottom: 10 }}>
            Flow Timeline
          </div>
          <ReactECharts option={timelineOption} style={{ height: 180 }} />
        </div>
        <div style={{ ...panel, padding: 16 }}>
          <div style={{ fontSize: 11, fontWeight: 700, color: "#475569", letterSpacing: 1, textTransform: "uppercase", marginBottom: 10 }}>
            Severity Distribution
          </div>
          <ReactECharts option={severityOption} style={{ height: 180 }} />
        </div>
      </div>

      {/* Attack type chips */}
      {uniqueAttackTypes.length > 0 && (
        <div style={{ ...panel, padding: "14px 20px" }}>
          <div style={{ fontSize: 11, fontWeight: 700, color: "#475569", letterSpacing: 1, textTransform: "uppercase", marginBottom: 12 }}>
            Detected Intrusion Types
          </div>
          <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
            {uniqueAttackTypes.map((type) => (
              <div
                key={type}
                style={{
                  background: `${ATTACK_COLOURS[type] ?? "#6b7280"}1a`,
                  border: `1px solid ${ATTACK_COLOURS[type] ?? "#6b7280"}44`,
                  borderRadius: 10,
                  padding: "8px 18px",
                  display: "flex",
                  flexDirection: "column",
                  alignItems: "center",
                  cursor: "pointer",
                  transition: "background 0.15s",
                }}
                onClick={() => setActiveFilter(type)}
              >
                <span style={{ color: ATTACK_COLOURS[type] ?? "#e2e8f0", fontWeight: 700, fontSize: 13 }}>
                  {type}
                </span>
                <span style={{ color: "#475569", fontSize: 10 }}>
                  {attackTypeData[type] ?? 0} flows
                </span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Filter bar */}
      <div
        style={{
          background: "var(--bg-card, #1e293b)",
          border: "1px solid var(--border-color, rgba(255,255,255,0.08))",
          borderRadius: 12,
          padding: "12px 16px",
          display: "flex",
          flexDirection: "column",
          gap: 10,
        }}
      >
        {/* Row 1: Search + Severity + Time */}
        <div style={{ display: "flex", gap: 10, flexWrap: "wrap", alignItems: "center" }}>
          {/* Search */}
          <div style={{ flex: "1 1 220px", position: "relative" }}>
            <span
              style={{
                position: "absolute",
                left: 10,
                top: "50%",
                transform: "translateY(-50%)",
                color: "#334155",
                fontSize: 12,
                pointerEvents: "none",
              }}
            >
              &#128269;
            </span>
            <input
              type="text"
              placeholder="Search source IP, dest IP, attack type..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              style={{
                width: "100%",
                padding: "6px 10px 6px 30px",
                borderRadius: 8,
                border: "1px solid #334155",
                background: "#0a1120",
                color: "#e2e8f0",
                fontSize: 12,
                outline: "none",
                boxSizing: "border-box",
              }}
            />
          </div>

          {/* Severity pills */}
          <div style={{ display: "flex", gap: 4, alignItems: "center", flexWrap: "wrap" }}>
            <span style={{ color: "#334155", fontSize: 10, fontWeight: 700, letterSpacing: 1, whiteSpace: "nowrap" }}>
              SEV:
            </span>
            {["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"].map((s) => (
              <Pill
                key={s}
                label={s}
                active={severityFilter === s}
                accent={SEVERITY_COLOUR[s] ?? "#3b82f6"}
                onClick={() => setSeverityFilter(s)}
              />
            ))}
          </div>

          {/* Time range */}
          <div style={{ display: "flex", gap: 4, alignItems: "center" }}>
            <span style={{ color: "#334155", fontSize: 10, fontWeight: 700, letterSpacing: 1, whiteSpace: "nowrap" }}>
              TIME:
            </span>
            {(["1h", "6h", "24h", "all"] as TimeRange[]).map((r) => (
              <Pill
                key={r}
                label={r === "all" ? "All" : `Last ${r}`}
                active={timeRange === r}
                accent="#3b82f6"
                onClick={() => setTimeRange(r)}
              />
            ))}
          </div>
        </div>

        {/* Row 2: Prediction / attack-type tabs + count */}
        <div style={{ display: "flex", gap: 4, flexWrap: "wrap", alignItems: "center" }}>
          <span style={{ color: "#334155", fontSize: 10, fontWeight: 700, letterSpacing: 1, marginRight: 2 }}>TYPE:</span>
          {["ALL", "ATTACK", "NORMAL", ...uniqueAttackTypes].map((f) => (
            <Pill
              key={f}
              label={f}
              active={activeFilter === f}
              accent={ATTACK_COLOURS[f] ?? "#3b82f6"}
              onClick={() => setActiveFilter(f)}
            />
          ))}
          <span style={{ marginLeft: "auto", color: "#334155", fontSize: 11, whiteSpace: "nowrap" }}>
            Showing{" "}
            <span style={{ color: "#94a3b8", fontWeight: 700 }}>{filteredFlows.length}</span>
            {" of "}
            <span style={{ color: "#94a3b8", fontWeight: 700 }}>{flows.length}</span>
            {" flows"}
          </span>
          {(searchQuery || activeFilter !== "ALL" || severityFilter !== "ALL" || timeRange !== "all") && (
            <button
              onClick={clearFilters}
              style={{
                padding: "3px 10px",
                borderRadius: 8,
                border: "1px solid #334155",
                background: "transparent",
                color: "#475569",
                fontSize: 10,
                cursor: "pointer",
                fontWeight: 700,
              }}
            >
              Clear
            </button>
          )}
        </div>
      </div>

      {/* Flow table */}
      <div style={{ ...panel, overflow: "hidden" }}>
        <div
          style={{
            padding: "12px 20px",
            borderBottom: "1px solid #0f172a",
            display: "flex",
            alignItems: "center",
            gap: 10,
          }}
        >
          <span style={{ fontSize: 12, fontWeight: 700, color: "#64748b", letterSpacing: 0.5 }}>
            LIVE NETWORK FLOWS
          </span>
          <LiveIndicator active={isMonitoring} />
        </div>
        <div style={{ overflowX: "auto" }}>
          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12, tableLayout: "auto" }}>
            <thead>
              <tr style={{ background: "#0a1120" }}>
                {["Time", "Src IP", "Dst IP", "Port", "Proto", "Bytes↑", "Bytes↓", "Duration", "Severity", "Type", "Conf.", "Top 3"].map(
                  (h) => (
                    <th
                      key={h}
                      style={{
                        padding: "10px 12px",
                        textAlign: "left",
                        color: "#334155",
                        fontWeight: 700,
                        fontSize: 10,
                        letterSpacing: 0.8,
                        textTransform: "uppercase",
                        whiteSpace: "nowrap",
                        verticalAlign: "middle",
                      }}
                    >
                      {h}
                    </th>
                  )
                )}
              </tr>
            </thead>
            <tbody>
              {filteredFlows.length === 0 ? (
                <tr>
                  <td colSpan={12} style={{ padding: "36px 24px" }}>
                    {!isMonitoring ? (
                      <div style={{ textAlign: "center", color: "#334155", fontSize: 13 }}>
                        Start monitoring to see live network flows.
                      </div>
                    ) : (
                      /* Diagnostic panel shown while monitoring is active but no flows have arrived */
                      <div style={{ display: "flex", flexDirection: "column", alignItems: "center", gap: 16 }}>
                        {/* Spinner */}
                        <div style={{ width: 32, height: 32, border: "3px solid #1e293b", borderTopColor: "#00d4ff", borderRadius: "50%", animation: "xdr-spin 1s linear infinite" }} />
                        <div style={{ color: "#475569", fontSize: 13, fontWeight: 600 }}>
                          Waiting for Suricata network flows…
                        </div>

                        {/* Diagnostic grid */}
                        <div style={{ display: "flex", gap: 12, flexWrap: "wrap", justifyContent: "center", marginTop: 4 }}>
                          {/* Cycle counter */}
                          {monitoringCycle !== undefined && (
                            <div style={{ background: "#0d1629", border: "1px solid #1e293b", borderRadius: 8, padding: "8px 14px", textAlign: "center", minWidth: 100 }}>
                              <div style={{ fontSize: 10, color: "#334155", fontFamily: "'Fira Code', monospace", letterSpacing: 1, marginBottom: 4 }}>CYCLES RUN</div>
                              <div style={{ fontSize: 20, fontWeight: 800, color: "#00d4ff", fontFamily: "'Fira Code', monospace" }}>{monitoringCycle}</div>
                            </div>
                          )}

                          {/* eve.json existence */}
                          <div style={{ background: "#0d1629", border: `1px solid ${suricataEveExists ? "#22c55e33" : "#ef444433"}`, borderRadius: 8, padding: "8px 14px", textAlign: "center", minWidth: 140 }}>
                            <div style={{ fontSize: 10, color: "#334155", fontFamily: "'Fira Code', monospace", letterSpacing: 1, marginBottom: 4 }}>EVE.JSON</div>
                            <div style={{ fontSize: 12, fontWeight: 700, color: suricataEveExists ? "#22c55e" : "#ef4444" }}>
                              {suricataEveExists === undefined ? "—" : suricataEveExists ? `✓ ${suricataEveBytes ? (suricataEveBytes / 1024).toFixed(1) + " KB" : "exists"}` : "✗ Not found"}
                            </div>
                          </div>

                          {/* Consecutive zero-flow cycles */}
                          {zeroFlowCycles !== undefined && zeroFlowCycles > 0 && (
                            <div style={{ background: "#0d1629", border: "1px solid #f59e0b33", borderRadius: 8, padding: "8px 14px", textAlign: "center", minWidth: 130 }}>
                              <div style={{ fontSize: 10, color: "#334155", fontFamily: "'Fira Code', monospace", letterSpacing: 1, marginBottom: 4 }}>IDLE CYCLES</div>
                              <div style={{ fontSize: 20, fontWeight: 800, color: "#f59e0b", fontFamily: "'Fira Code', monospace" }}>{zeroFlowCycles}</div>
                            </div>
                          )}
                        </div>

                        {/* Actionable hint */}
                        <div style={{ maxWidth: 520, textAlign: "center", color: "#334155", fontSize: 11, lineHeight: 1.7, fontFamily: "'Fira Code', monospace" }}>
                          {suricataEveExists === false
                            ? "C:\\SuricataLogs\\eve.json not found. Ensure Suricata is running as Administrator and writing to C:\\SuricataLogs\\"
                            : suricataEveExists && suricataEveBytes === 0
                            ? "eve.json exists but is empty. Suricata may still be initializing or the capture interface GUID may be incorrect."
                            : "Flows will appear as soon as Suricata processes traffic on the configured interface. Normal traffic also shows as BENIGN rows."}
                        </div>
                      </div>
                    )}
                  </td>
                </tr>
              ) : (
                filteredFlows.map((f, idx) => (
                  <tr
                    key={`${f.src_ip}-${f.dest_ip}-${f.dest_port}-${idx}`}
                    style={{
                      borderBottom: "1px solid #0a1120",
                      background:
                        f.prediction === "ATTACK"
                          ? `${f.color}0d`
                          : idx % 2 === 0
                          ? "#1e293b"
                          : "#192334",
                      transition: "background 0.1s",
                    }}
                  >
                    <td style={{ padding: "8px 12px", color: "#475569", whiteSpace: "nowrap", verticalAlign: "middle" }}>
                      {fmtTime(f.timestamp)}
                    </td>
                    <td style={{ padding: "8px 12px", fontFamily: "monospace", color: "#60a5fa", fontSize: 11, whiteSpace: "nowrap", verticalAlign: "middle" }}>
                      {f.src_ip}
                    </td>
                    <td style={{ padding: "8px 12px", fontFamily: "monospace", color: "#818cf8", fontSize: 11, whiteSpace: "nowrap", verticalAlign: "middle" }}>
                      {f.dest_ip}
                    </td>
                    <td style={{ padding: "8px 12px", color: "#475569", whiteSpace: "nowrap", verticalAlign: "middle" }}>{f.dest_port || "—"}</td>
                    <td style={{ padding: "8px 12px", color: "#94a3b8", whiteSpace: "nowrap", verticalAlign: "middle" }}>{f.protocol || "—"}</td>
                    <td style={{ padding: "8px 12px", color: "#94a3b8", textAlign: "right", whiteSpace: "nowrap", verticalAlign: "middle" }}>
                      {fmtBytes(f.bytes_sent)}
                    </td>
                    <td style={{ padding: "8px 12px", color: "#94a3b8", textAlign: "right", whiteSpace: "nowrap", verticalAlign: "middle" }}>
                      {fmtBytes(f.bytes_received)}
                    </td>
                    <td style={{ padding: "8px 12px", color: "#475569", textAlign: "right", whiteSpace: "nowrap", verticalAlign: "middle" }}>
                      {(f.flow_duration ?? 0).toFixed(2)}s
                    </td>
                    <td style={{ padding: "8px 12px", whiteSpace: "nowrap", verticalAlign: "middle" }}>
                      <SeverityBadge severity={f.severity} size="sm" />
                    </td>
                    <td style={{ padding: "8px 12px", minWidth: 160, whiteSpace: "nowrap", verticalAlign: "middle" }}>
                      <span
                        style={{
                          display: "inline-flex",
                          alignItems: "center",
                          gap: 5,
                          background: `${f.color}1a`,
                          color: f.color,
                          border: `1px solid ${f.color}44`,
                          borderRadius: 20,
                          padding: "2px 10px",
                          fontWeight: 700,
                          fontSize: 10,
                          whiteSpace: "nowrap",
                        }}
                      >
                        {f.traffic_icon} {f.traffic_label}
                      </span>
                    </td>
                    <td
                      style={{
                        padding: "8px 12px",
                        color: f.color,
                        fontWeight: 700,
                        textAlign: "right",
                        fontSize: 11,
                        whiteSpace: "nowrap",
                        verticalAlign: "middle",
                      }}
                    >
                      {(f.confidence ?? 0).toFixed(1)}%
                    </td>
                    <td style={{ padding: "8px 12px", whiteSpace: "nowrap", verticalAlign: "middle" }}>
                      <Top3Tooltip top3={f.top3} />
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
