# `crates/mission` — Rust Exploration Graph, Policy/Approval Gate, Loop Breakers & MCP/gRPC Gateway (Design Draft)

> Status: **Brainstorming / Not yet added to workspace `Cargo.toml`**
> Companion Doc: [`docs/AGENT_EFFECT_DESIGN.md`](../../docs/AGENT_EFFECT_DESIGN.md) (TypeScript + Effect agent orchestrator)
> Date: `2026-12-08`

`crates/mission` is the **deterministic, LLM-free governance and exploration-state engine** inside `ablework/core`. While `crates/graph` stores the **Asset Graph** (*"what exists on the target"*), `crates/mission` stores the **Exploration Graph** (*"what goals exist, what was tried, what hypotheses were closed, what negative coverage was verified, and why"*) and enforces **all security brakes** (`PreToolUse` approvals, budgets, fail/sweep loop breakers, untrusted-output nonce framing, and sealed credentials) before any tool executes.

Because these brakes live in Rust behind gRPC (`MissionService`) and an optional MCP gateway, **any** agent — our TypeScript Effect orchestrator, or external MCP clients (Claude Code, Antigravity, OpenCode, Codex) — obeys the exact same scope, budget, approval, and evidence guarantees.

---

## 1. Inspiration & Open-Source Prior Art

| ARTEX Subsystem | What `crates/mission` adopts in pure Rust | Key Improvement in `ablework/core` |
|---|---|---|
| `db/exploration.go`, `agent/hypothesis.go`, `agent/coverage_ledger.go` | Goals (`prove_goal`), discrete Intents, Hypothesis ledger (`close_reason` + `reopen_reason` + `new_evidence`), negative Coverage Ledger (*"absent finding != clean target"*) | Backed by embedded SQLite (`rusqlite`) + typed Protobuf/gRPC — zero Postgres requirement, linked cleanly to `GraphStore` entities via canonical `schema::EntityId`s. |
| `agent/coldgraph.go` | Pure graph compaction folding exploration subtrees inactive $\ge R$ rounds into digest nodes | Zero-LLM deterministic graph pass keeping planner context small on multi-hour assessments. |
| `guard/guard.go`, `intercept/` | `PreToolUse` allow / deny / ask-human policy gate, risk tiers, full audit log with approver identity | Inspects **strongly-typed gRPC request structs** (`target`, `mode`, `max_requests`, `allow_state_changing`) instead of fragile Bash `argv` parsing! |
| `agent/failloop.go`, `agent/gate_constant.go`, `agent/budget.go` | Fail-loop breaker (3 identical `(tool, input, error)` failures), constant-gate sweep-loop breaker ($N$ distinct inputs returning identical responses), budget wrap-up mode | Enforced server-side per intent so a buggy or prompt-injected LLM cannot bypass its own circuit breakers. |
| `agent/untrusted_boundary.go` | Per-mission cryptographic nonce markers around all target-controlled data (HTTP bodies, JS snippets, DNS TXT, headers) | Applied automatically at the gRPC/MCP response boundary before untrusted bytes ever reach an LLM prompt. |
| `db/secrets.go` | AES-256-GCM sealed credentials with per-column AAD | Workers reference auth cookies/headers/API keys by opaque `credential_id` handles — raw secrets are injected inside Rust (`traffic`/`probe`/`domain`) and never enter the LLM's context window! |
| `RSI.md` (Loop B) | Evidence-gated candidate lessons `(cue, action, evidence)` with owner-only adoption | Stored cleanly in SQLite; never self-adopts or mutates prompts/policies. |

---

## 2. Core Modules

```text
crates/mission
  ├── store.rs       — SQLite persistence: missions, goals, intents (with lease/heartbeat),
  │                    hypotheses, coverage_entries, audit_log, approvals, lessons
  ├── coldgraph.rs   — Pure graph compaction (inactive >= R rounds, min block size K -> digest)
  ├── policy.rs      — Typed PreToolUse evaluator (Scope + ReconMode + RiskTier + custom rules
  │                    + budget check -> Allow | Deny(reason) | AskApproval(approval_id) | WrapUpOnly)
  ├── breakers.rs    — Deterministic FailLoopDetector & SweepLoopDetector per intent
  ├── envelope.rs    — Per-mission CSPRNG nonce framing (`ring::rand`) for untrusted tool output
  ├── keyring.rs     — AES-256-GCM (`ring::aead`) sealed credential store with per-row AAD
  └── mcp.rs         — Optional MCP tool adapter exposing policy-gated core services to external IDEs/agents
```

---

## 3. Two-Graph Link With `crates/graph`

```text
  GraphStore (Asset Graph: "What exists?")
    domain:api.acme.test ──► website:https://api.acme.test ──► endpoint:POST:/v1/users/{id}
                                                                       ▲
                                                              (entity_id anchor)
                                                                       │
  MissionStore (Exploration Graph: "What was tried & why?")            │
    Goal("Find auth bypasses")                                         │
      ├── Hypothesis("IDOR on /v1/users/{id}", status=open) ───────────┘
      │     └── Intent#14 (leased by worker-2, budget: 25 reqs)
      │           ├── AuditEntry(probe.run_auth_matrix -> ALLOW)
      │           ├── CoverageEntry(surface=/v1/users/{id}, risk=idor, outcome=reported, evidence=ex#412)
      │           └── FindingRef(finding_id, PoE=ExploitVerified)
      └── Hypothesis("SQLi on /login", status=closed, close_reason="parameterized error/timing negative sweep")
            └── [Planner blocked from re-spawning SQLi on /login without new_evidence + reopen_reason]
```

---

## 4. Typed Authorization & Budget Lifecycle

Every active tool invocation passes through `MissionEngine::authorize_tool_call`:

1. **Scope & Mode Check**: Validates target host/URL/IP against the mission's `domain::Scope` and `ReconMode`.
2. **Budget & Wrap-Up Check**:
   - Under budget -> normal evaluation.
   - At soft wrap-up threshold -> **only write-back tools** (`record_fact`, `record_coverage`, `upsert_hypothesis`, `propose_finding`, `attach_evidence`) are allowed; probing tools return `WrapUpOnly` (never counted as fail-loop errors!).
3. **Circuit Breakers**:
   - Checks `FailLoopDetector` (same `(tool, canonical_input_hash, error_code)` $\ge 3$ times -> `FailLoopDetected`).
   - Checks `SweepLoopDetector` (same route returning identical `(status, simhash)` across $\ge N$ varied inputs -> `SweepLoopDetected`).
4. **Policy Rules & Human Approval**:
   - Risk tiers: `ReadOnly` (auto-allow) → `Passive` (auto-allow) → `ActiveProbing` (policy/noise-governed) → `StateChanging` / `ExploitVerify` (default: `AskApproval` unless mission policy explicitly allows).
   - `AskApproval` creates a durable pending approval record and emits `MissionEvent::ApprovalRequested` over gRPC so the TypeScript Effect fiber suspends cleanly on a `Deferred` until an operator clicks Approve/Deny!
5. **Audit Record**: Every decision (`Allow`, `Deny`, `ApprovedBy(subject)`, `DeniedBy(subject)`, `BreakerTripped`) is immutably logged.

---

## 5. gRPC Surface (`MissionService` in `crates/proto` + `crates/services`)

- **Mission & Goals**: `CreateMission`, `PauseMission`, `CancelMission` (with typed cause), `SetGoals`, `ProveGoal`
- **Exploration & Ledgers**: `EnqueueIntent`, `ClaimIntent` (with lease TTL + `HeartbeatIntent`), `CompleteIntent`, `UpsertHypothesis`, `RecordCoverage`, `CompactColdGraph`, `GetMissionSnapshot`
- **Governance & Approvals**: `AuthorizeToolCall`, `ReportToolOutcome` (feeds fail/sweep breakers!), `ResolveApproval`, `ListPendingApprovals`, `GetAuditLog`
- **Credentials & Nonce Framing**: `SealCredential`, `ListCredentialRefs` (never returns plaintext!), `WrapUntrustedOutput`
- **Event Stream**: `StreamMissionEvents` (graph changes, intent state changes, approval requests, steering messages, breaker trips) — consumed directly as an `Effect.Stream` by the TypeScript orchestrator!

---

## 6. Pure-Rust Dependencies (MIT / Apache-2.0)

- `domain` (`Scope`, `ReconMode`, `NoiseProfile`), `graph`, `schema`, `rusqlite`, `ring` (AES-256-GCM + CSPRNG nonces + SHA-256), `serde`, `serde_json`, `thiserror`, `tracing`.
- Zero LLM dependencies, zero network dependencies, zero GPL/MPL dependencies.

---

## 7. Open Questions for Discussion

1. **Tool execution boundary**: Should `MissionService` act as an **authorizer + ledger** called by the Effect-TS orchestrator before invoking `DomainService`/`ProbeService`/`TrafficService`, OR should `MissionService` expose a unified `InvokeTool(mission_id, intent_id, tool_request)` proxy RPC so tool calls *physically cannot* bypass authorization? *(Recommended: support signed short-lived `ExecutionPermit` tokens minted by `AuthorizeToolCall` and verified by active gRPC services, or a unified gateway RPC!)*
2. **MCP Server exposure**: Should `crates/services` also expose an HTTP/SSE MCP endpoint backed by `crates/mission` so Claude Code / Antigravity / OpenCode can plug straight into `ablework/core` as governed tools?
3. **Credential injection**: Should `keyring.rs` encrypt secrets with a master key loaded from OS env/file (`ABLEWORK_MASTER_KEY`, zeroized in memory via `zeroize`), matching ARTEX's `KeyDir` separation?
