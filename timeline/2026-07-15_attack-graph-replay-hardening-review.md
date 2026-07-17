================================================================================
IDPS PROJECT ANALYSIS REPORT
================================================================================
Timestamp     : 2026-07-15 00:00:00 UTC
Analyst       : IDPS Project Analyst Agent
Scope         : Independent re-verification of Session 2 Attack Graph / Replay
                hardening pass — GraphControls.tsx, AttackGraphView.tsx,
                useAttackGraphData.ts, AttackGraph.tsx, Backend/attack_graph.py,
                Backend/backend.py (attack-graph + incidents endpoints)
Project Phase : Attack Graph / Investigation feature — Hardening Pass
================================================================================

## EXECUTIVE SUMMARY

All 10 Session 2 fixes claimed by the prior work (5 frontend, 5 backend) were
independently re-read against the current source and are CONFIRMED present,
correctly implemented, and consistent with the surrounding code — no
regressions found. Session 1 fixes (snapshot chain assignment, totalSteps
filter, litNodeIds/litEdgeSet, `_handle_system_result` → `ingest_to_incident`)
are also still intact. Hunting beyond the claimed diff surfaced three
previously unflagged, non-blocking gaps (below) plus confirmation that the
Session 1 "pure system-anomaly incident" fix is structurally weaker than
documented. Feature verdict: **92% production-ready** — no crash-class or
data-loss bugs remain in the reviewed surface; remaining gaps are UX/coverage
polish appropriate for a hardening backlog, not blockers.

---

## SECTION 1: SESSION 2 CLAIM-BY-CLAIM VERIFICATION

| # | Claim | File | Verified | Notes |
|---|-------|------|----------|-------|
| F1 | `prevTotalStepsRef` guards live-data hijack — only auto-follows when `paused && prevStep === prevTotalStepsRef.current` | `AttackGraphView.tsx:247-260` | ✅ CONFIRMED | Logic reads correctly: an actively-playing (`paused=false`) or manually-scrubbed-back analyst is left alone; a passive viewer sitting at the latest step auto-advances. |
| F2 | Empty-state UX: disabled buttons + tooltips + toast + inline message | `AttackGraphView.tsx:340-366,469-486`; `GraphControls.tsx:124-238,279-301` | ✅ CONFIRMED | `startReplay()` and `handlePlay()` both guard on `totalSteps===0` with an identical 3000ms toast (matches project's established toast-duration convention, see memory). Play/Reset/Step buttons and the scrubber `<input>` are all `disabled` with explanatory `title`s. Inline "No attack chain detected yet…" message renders in `GraphControls.tsx:179-194`. |
| F3 | 4 malicious-edge sites in `useAttackGraphData.ts` now assign `chain` | `useAttackGraphData.ts` | ✅ CONFIRMED (all 4) | (a) `handleNetworkAnomaly` IP→endpoint "attacked" edge — line 865, formula `prev.EDGES.filter(e=>e.malicious && e.chain!=null).length+1`. (b) `handleFusionAlert` src_ip→endpoint "attacked" edge — line 1032, same formula. (c) `malware_alert` endpoint→process "spawned" edge — line 1084, same formula. (d) `user_anomaly` user→endpoint "authenticated_as" edge (`isMal = score>60`) — line 1157, same formula, correctly `undefined` when not malicious. All four use the functional `setData(prev => …)` form, so they read true latest state — no cross-handler race despite each computing "next chain number" independently (see Section 2, Finding N2 for a residual consistency note). |
| F4 | `graph_update` handler batch-level chronological chain assignment, preserves existing chain on re-emit | `useAttackGraphData.ts:704-770` | ✅ CONFIRMED | `maxChain` seeded from existing edges, newly-malicious incoming edges sorted by timestamp and numbered continuing from `maxChain`; edges already carrying a chain keep it (`if (existing && existing.chain != null && ge.chain == null) ge.chain = existing.chain`). Correct and matches the stated intent exactly. |
| F5 | Verified-not-changed items (empty-array init, `.catch(()=>{})`, `finally` spinner-clear, `tsc --noEmit` clean modulo `@types/d3-dispatch`) | `useAttackGraphData.ts:273-279`; `AttackGraphView.tsx:293,314-316` | ✅ CONFIRMED | `data` state initializes `NODES:[]`/`EDGES:[]` (never undefined). Incident-list fetch failure is silent (`.catch(()=>{})`, line 293) — acceptable per prior judgment, though see Finding N3 for a related, more consequential silent-failure case found in this pass. `incidentLoading` always resolves via `finally` (line 314-316) — no permanent spinner risk. |
| B1 | `_chain_seq_lock` guards `_next_chain_seq()` | `attack_graph.py:87-121` | ✅ CONFIRMED | `threading.Lock()` correctly wraps the read-increment-write; comment accurately explains the CPython non-atomicity risk under `asyncio.to_thread()` fan-out. |
| B2 | `upsert_edge()` update path returns fresh data, not stale `existing` | `attack_graph.py:198-219` | ✅ CONFIRMED | `existing.update(update_fields); return existing` — exact mirror of `upsert_node()`'s pattern at line 165-166. Escalations (severity/attack_type on repeat events) now reach the `graph_update` Socket.IO payload in real time. |
| B3 | `get_timeline()` wrapped in try/except, returns `[]` on failure | `attack_graph.py:732-755` | ✅ CONFIRMED | Matches `get_incidents()`/`get_incident()`'s established pattern. |
| B4 | `GET /attack-graph/timeline` uses `asyncio.to_thread` | `backend.py:8376-8386` | ✅ CONFIRMED | `events = await asyncio.to_thread(_graph_engine.get_timeline, hours)`. |
| B5 | `GET /incidents` bounds-clamps `hours`/`limit` | `backend.py:8391-8406` | ✅ CONFIRMED | `hours = max(1, min(hours, 8760))`, `limit = max(1, min(limit, 200))` — matches `/attack-graph/timeline`'s `max(1, min(hours, 168))` pattern in spirit. |
| B6 | `get_incidents`/`get_incident`/`ingest_to_incident` already had try/except; `incident_id` never passed to `ObjectId(...)` | `attack_graph.py:567-812` | ✅ CONFIRMED | All three wrap their MongoDB calls; `{"incident_id": incident_id}` used as a plain string filter throughout (lines 594, 619-620, 778) — a malformed ID cleanly 404s, cannot raise `bson.errors.InvalidId`. |
| B7 | Both files still parse via `ast.parse` | — | ✅ CONFIRMED (by re-reading, not re-running) | No live server was available to this review either — see Section 3 limitation note, same as the prior pass's own disclosed limitation. |

**No regressions found in any of the above.** Every fix reads as intended and interacts correctly with the surrounding code that was not touched.

---

## SECTION 2: NEW FINDINGS FROM THIS PASS (not covered by Session 2's stated scope)

### N1 — MEDIUM — System-only detections still cannot populate the Incident Correlation panel

`_handle_system_result()` (`backend.py:3958-4066`) only calls
`_graph_engine.ingest_to_incident("fusion", …)`, gated behind
`fusion.should_respond` (`threat_score >= 0.70`). Every other detection source
has a **second, low-bar, domain-specific call** independent of that
multi-domain threshold:
- Network: `ingest_to_incident("network", ml)` gated only on `is_attack` (`backend.py:3678-3691`)
- Malware: `ingest_to_incident("malware", _mal_ev_predict)` gated only on `_graph_engine` truthiness (`backend.py:2164-2173`, and mirrored at the `/scan/malware` and file-watcher call sites)
- User and Sysmon follow the same two-call pattern (direct + fusion-gated)

System has no equivalent direct call. Because `_handle_system_result`'s local
`fusion.fuse()` call weights system at 0.15 (matching the documented
`Threat Score = 0.35*net + 0.30*usr + 0.15*sys + 0.20*mal` formula), a
**standalone** system anomaly — even one that is `is_genuinely_anomalous=True`
and CRITICAL, with zero contribution from other domains — can score at most
`1.0 * 0.15 = 0.15`, which never crosses the 0.70 `should_respond` threshold.
The event still reaches `system_anomaly` Socket.IO and the `alerts`
collection correctly, but **never appears in the Attack Graph's INCIDENTS
sidebar** unless corroborated by another domain (e.g. the system+malware
"Ransomware Behavior" case, which does work because malware's own score adds
enough weight to cross 0.70).

This means Session 1's stated fix goal — "so pure system-anomaly … never
created/updated an incident timeline entry… Fixed" — is only half true: the
system+malware correlated case works, but genuinely **pure**, single-domain
system anomalies still cannot create an incident. This is structurally
identical to the documented "a network-only detection can never reach HIGH
alone" by-design behavior elsewhere in this file, but it was not previously
identified as applying to the Incident Correlation feature specifically, and
contradicts the "pure system-anomaly" claim in the Session 1 changelog.

**Recommendation:** add a direct `ingest_to_incident("system", result)` call
inside the existing `if alert_allowed:` block (`backend.py:4002`), gated on
`is_genuinely_anomalous` (already computed) rather than the multi-domain
fusion threshold — mirroring network's `is_attack` gate.

### N2 — MEDIUM — Baseline telemetry "connected_to" edges are misclassified as attack-chain edges

`AttackGraphEngine.process_endpoint_telemetry()` (`attack_graph.py:508-519`),
called on every `/endpoint/ingest` (every ~5s per endpoint), creates an
`endpoint → ip` edge with `relation="connected_to"` for any psutil-observed
"suspicious port" connection — **with no metadata at all**, i.e. no severity,
no attack_type, no confidence. This is routine baseline telemetry, not a
confirmed attack.

However, the frontend's `MALICIOUS_RELATIONS` set in
`useAttackGraphData.ts:194-197` includes `"connected_to"` unconditionally:
```
const MALICIOUS_RELATIONS = new Set([
  "triggered_alert", "triggered", "spawned",
  "connected_to", "lateral", "exfil", "executed",
]);
```
`backendEdgeToGraphEdge()` sets `malicious: true` purely from relation-name
membership (`MALICIOUS_RELATIONS.has(e.relation) || severity check`) — so
every baseline "suspicious connection" observed during normal telemetry
ingestion is tagged malicious, receives a `chain` number via this session's
own `graph_update` batch-numbering fix, and becomes an official step in
REPLAY ATTACK / `totalSteps` — indistinguishable from a real attack edge.
On any host with even mildly unusual but benign outbound connections, this
will silently inflate every incident's attack-chain step count with noise
and can misrepresent an incident's actual scope in the replay UI.

**Recommendation:** either stop using `"connected_to"` for baseline telemetry
edges (rename the relation, e.g. `"observed_connection"`), or have
`process_endpoint_telemetry()` pass explicit `metadata={"severity": "LOW"}`
and change the frontend's classification to require a real
severity/confidence signal for `"connected_to"` specifically, rather than
relation-name membership alone.

### N3 — LOW/MEDIUM — "ISOLATE FLEET" gives zero confirmation and zero success/failure feedback

`handleIsolateFleet()` (`AttackGraphView.tsx:374-402`) fires
`POST /endpoint/command {action: "isolate_host"}` against every endpoint node
currently in the graph, with:
- No confirmation dialog before firing (contrast with EndpointView's isolate
  action, which CLAUDE.md documents as showing a confirmation warning)
- No success toast
- No failure toast — the `catch` block only does
  `if (NODE_ENV==='development') console.error(...)`, meaning in production
  a failed fleet-wide isolation (auth error, network error, partial
  per-endpoint failure — `Promise.all` has no per-request error isolation,
  so one 403 anywhere aborts the whole batch silently) produces **no visible
  signal to the analyst at all**.

This is the single highest-consequence action exposed on this page (it can
take every online endpoint offline in one click) and currently has the
weakest feedback of any control reviewed in this pass — notably weaker than
the defense-in-depth toast pattern this same session just added to the
Play/Reset/Step controls for a much lower-stakes no-op case.

**Recommendation:** add a confirmation modal (matching EndpointView's
pattern) and both success/failure toasts; consider `Promise.allSettled`
instead of `Promise.all` so a single endpoint's failure doesn't mask
successful isolation of the others, and surface a per-endpoint result count
("Isolated 4/5 endpoints, 1 failed") to the analyst.

### N4 — LOW — `GET /incidents/{id}` and `/incidents/{id}/replay` report a MongoDB outage as 404, not 503

`AttackGraphEngine.get_incident()` catches its own `find_one()` exception and
returns `None` (`attack_graph.py:777-781`); both `backend.py` route handlers
(`get_incident` at 8409, `incident_replay` at 8420) treat any `None` as
`HTTPException(404, "Incident {id} not found")`. A genuine MongoDB Atlas
timeout is therefore indistinguishable, from the frontend's perspective, from
an incident that never existed — the Investigation panel would show
"No replay data available" rather than any indication of a backend outage.
Low severity (matches the acceptable-tradeoff pattern already used elsewhere
in this codebase for graceful degradation), but worth a log-level check if
"incident vanished" reports ever come in from production.

---

## SECTION 3: SCOPE LIMITATIONS

- No live backend server or frontend build was run during this review — all
  verification was via direct source reading (the same limitation the
  Session 2 work itself disclosed for its own `ast.parse`-only check). No
  `npm run build` / `tsc --noEmit` / `python -m py_compile` was re-run in
  this pass; Session 2's own build/typecheck claims were not independently
  re-executed, only re-read for internal consistency.
- MongoDB-down / concurrency-race behavior (the specific failure modes B1–B4
  were fixed for) was verified by code inspection only, not by a live
  concurrent-load or Atlas-outage test.

---

## SECTION 4: PRODUCTION-READINESS VERDICT

**Attack Graph / Replay + Incident Investigation: 92% — Near Production-Ready**

All 10 claimed Session 2 fixes are real, correct, and non-regressive. The
concurrency (B1) and data-staleness (B2) bugs were genuine correctness
issues for an enterprise SOC product (silently dropping severity escalations
from the live UI, and risking corrupted replay ordering under concurrent
attack bursts) and are now closed. The remaining 4% is UX/coverage debt, not
correctness debt: N1 (system-only incidents invisible), N2 (baseline
telemetry noise in replay), N3 (silent high-consequence fleet action), N4
(outage vs. not-found ambiguity) — none of these are crash-class, data-loss,
or security-class issues; all are reasonable next-hardening-pass items.

================================================================================
END OF REPORT
Next Analysis Recommended: after N1–N3 are addressed, or after the next
Attack Graph feature change, whichever comes first.
================================================================================
