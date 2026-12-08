# Effect-TS Agent Orchestrator — Design Notes (Option 1 Hybrid Architecture)

> Status: **Brainstorming / Architecture Blueprint**
> Companion Rust Spec: [`crates/mission/DESIGN.md`](../crates/mission/DESIGN.md)
> Runtime: **TypeScript + Bun + Effect (`effect`, `@effect/ai`, `@effect/workflow`, `@effect/platform`, `@effect/rpc`)**
> Date: `2026-12-08`

This document specifies the **TypeScript + Effect** agent layer that drives `ablework/core`'s pure-Rust gRPC services (`VaultService`, `GraphService`, `DomainService`, `MissionService`, plus planned `PathwayService`, `TrafficService`, `AtlasService`, `ProbeService`, `CanaryService`, `DossierService`).

---

## 1. Why Hybrid (Rust Core + Effect-TS Agent) Works So Well

| Concern | Owner | Why |
|---|---|---|
| AST/Deobfuscation, DNS/TLS/MITM, SQLite, Scope/SSRF, Policy/Approvals, Loop Breakers, Sealed Secrets | **Rust (`ablework/core`)** | Zero-overhead static/network crunching + unbypassable memory-safe security perimeter shared across all clients (Effect orchestrator or MCP). |
| LLM Provider SDKs, Planner/Worker/Retester Loops, Prompt & Skill Engineering, Streaming SSE, Approval UI, Playwright Browser | **TypeScript + Effect (Bun)** | Day-0 LLM provider support (`@effect/ai-*`), ~50 ms reload iteration, native structured concurrency (`Fiber`, `Queue`, `Deferred`, `SubscriptionRef`, `Stream`), and end-to-end typed errors (`Effect<A, E, R>`). |

**Key architectural win over ARTEX:** Instead of spawning Kali Bash containers and parsing shell stdout/argv, every tool in the Effect `Toolkit` calls a **strongly-typed gRPC RPC** generated from `ablework/core/crates/proto` (via `@bufbuild/protobuf` + `@connectrpc/connect-node`), validated on both ends by Effect `Schema` and Rust `MissionService`.

---

## 2. How Every ARTEX Agent Primitive Maps to Effect-TS

| ARTEX Go Mechanism | Native Effect-TS Primitive |
|---|---|
| `Engine.Run` + `context.WithCancelCause` + `BeginDelete` barrier | `Effect.scoped` + `Fiber.forkScoped` + `Fiber.interruptWith(Cause)` (structured concurrency guarantees zero leaked workers on cancel/delete!) |
| Debounced event-driven Planner wake-up | `Stream.fromAsyncIterable(mission.streamEvents)` → `Stream.debounce("500 millis")` → `Stream.runForEach` |
| Bounded N concurrent Workers | `Semaphore.make(maxWorkers)` + `Effect.forkScoped` per claimed `Intent` |
| `steerBox` (mid-run worker course-correction) | `Queue.unbounded<SteerMessage>` per worker fiber, drained via `Queue.takeAll` before each model turn / tool call |
| Human approval (`intercept`) & `ask_operator` | `Deferred.make<ApprovalDecision>` (or `@effect/workflow` `DurableDeferred` to survive process restarts!) — fiber sleeps at 0% CPU until resolved |
| `/btw` Side Questions (`sidequestion/`) | `SubscriptionRef<ContextSnapshot>` updated atomically on valid message boundaries; side-question fiber forks independently with `Semaphore.make(4)` + `Effect.timeout("120 seconds")` |
| `llmpool` (failover, worker rotation, context-window skip) | Composable `LlmPool` `Effect.Service` over `@effect/ai` `LanguageModel` + `Ref<RotationCursor>` + `Effect.catchTags` + `Schedule.exponential` |
| `llmrec` (raw wire capture + token/cost telemetry) | Decorator `Layer` wrapping `LanguageModel` + `Effect.withSpan` + `Metric` (propagating OpenTelemetry `traceparent` over gRPC into Rust `tracing`!) |
| `agent/triage.go` (cheap dedup decision model) | Dedicated fast/small `TriageModel` service tag using `LanguageModel.generateObject` over top-10 relevant findings |
| Budget wrap-up phase (`wrapup.go`) | Tagged `WrapUpRequired` error swaps worker's `Toolkit` to `WriteBackOnlyToolkit` for 1 final turn so discovered facts are never lost |

---

## 3. High-Level Package Layout (Bun + Effect Workspace)

```text
pilot/  (e.g. packages/pilot or apps/pilot in your TS monorepo)
├── src/
│   ├── proto/                 # Auto-generated TS gRPC clients from core/crates/proto
│   ├── services/
│   │   ├── CoreClients.ts     # Effect.Service Layers: Vault, Graph, Domain, Mission, Pathway, Traffic, Probe, Atlas, Dossier
│   │   ├── LlmPool.ts         # Multi-provider failover + worker rotation + window-size filter (@effect/ai-*)
│   │   ├── LlmRecorder.ts     # Wire transcript + token/cost/latency metrics Layer
│   │   ├── TriageModel.ts     # Fast cheap model Layer for closed-list finding deduplication
│   │   └── BrowserTool.ts     # Optional Playwright / CDP Effect service (routed through core Traffic proxy!)
│   ├── tools/
│   │   ├── guard.ts           # Wraps every Tool handler with Mission.authorizeToolCall + Deferred approval + ReportToolOutcome
│   │   ├── plannerTools.ts    # Read-only + graph/mission/hypothesis/intent/todo tools (NO target probing!)
│   │   ├── workerTools.ts     # Scoped recon/deobfuscate/pathway/traffic/probe/atlas/canary/coverage tools
│   │   ├── retesterTools.ts   # Isolated replay/verify/dossier PoE & counterevidence tools
│   │   └── wrapupTools.ts     # Write-back-only subset used when worker hits budget wrap-up
│   ├── roles/
│   │   ├── GoalsRole.ts       # Decomposes target prompt + scope into structured Goal[] + Constraints
│   │   ├── PlannerRole.ts     # Event-driven debounced planner with cold-graph compaction & persistent TodoStore
│   │   ├── WorkerRole.ts      # Bounded single-intent executor with lease heartbeat, steerBox, and snapshot publishing
│   │   ├── RetesterRole.ts    # Fresh-context adversarial verifier elevating/refuting PoE before dossier export
│   │   └── SideQuestion.ts    # /btw independent Q&A fiber over SubscriptionRef<ContextSnapshot>
│   ├── skills/
│   │   └── loader.ts          # Loads SKILL.md playbooks (API recon, GraphQL, auth bypass, JS audit) as data blocks
│   ├── workflows/
│   │   └── MissionWorkflow.ts # Durable mission lifecycle (@effect/workflow) surviving process restarts
│   └── api/
│       └── server.ts          # @effect/rpc + SSE HTTP gateway for Web UI (graph, traffic, approvals, /btw)
```

---

## 4. Core Effect Abstractions (Concrete Sketches)

### 4.1 Typed Errors Across the Rust ↔ Effect Boundary
Every governance brake from `crates/mission` maps to an explicit `Schema.TaggedError` — impossible to ignore silently:

```ts
import { Schema } from "effect"

export class ScopeDenied extends Schema.TaggedError<ScopeDenied>()("ScopeDenied", {
  target: Schema.String,
  reason: Schema.String,
}) {}

export class ApprovalRequired extends Schema.TaggedError<ApprovalRequired>()("ApprovalRequired", {
  approvalId: Schema.String,
  tool: Schema.String,
  riskTier: Schema.Literal("active_probing", "state_changing", "exploit_verify"),
  summary: Schema.String,
}) {}

export class FailLoopDetected extends Schema.TaggedError<FailLoopDetected>()("FailLoopDetected", {
  tool: Schema.String,
  repeatCount: Schema.Number,
}) {}

export class SweepLoopDetected extends Schema.TaggedError<SweepLoopDetected>()("SweepLoopDetected", {
  route: Schema.String,
  identicalResponses: Schema.Number,
}) {}

export class BudgetWrapUp extends Schema.TaggedError<BudgetWrapUp>()("BudgetWrapUp", {
  intentId: Schema.String,
  remainingWriteBackTurns: Schema.Number,
}) {}
```

### 4.2 Policy-Gated Tool Middleware (`tools/guard.ts`)
Every worker tool runs through ONE shared Effect combinator — no tool can accidentally skip authorization, human approvals, nonce framing, or fail-loop accounting:

```ts
import { Deferred, Effect } from "effect"

export const withMissionGuard = <Input, Output, E, R>(
  toolName: string,
  exec: (input: Input, permitToken: string) => Effect.Effect<Output, E, R>,
) =>
  (input: Input) =>
    Effect.gen(function* () {
      const mission = yield* MissionClient
      const approvals = yield* ApprovalHub
      const ctx = yield* IntentContext

      // 1. Ask Rust MissionService to check Scope, Mode, Budgets, Fail/Sweep Breakers, Policy
      const decision = yield* mission.authorizeToolCall({
        missionId: ctx.missionId,
        intentId: ctx.intentId,
        toolName,
        inputJson: JSON.stringify(input),
      })

      if (decision._tag === "Deny") {
        return yield* Effect.fail(new ScopeDenied({ target: toolName, reason: decision.reason }))
      }
      if (decision._tag === "WrapUpOnly") {
        return yield* Effect.fail(new BudgetWrapUp({ intentId: ctx.intentId, remainingWriteBackTurns: 1 }))
      }

      // 2. If policy requires human sign-off, suspend fiber cleanly on a Deferred until resolved
      let permitToken = decision.permitToken
      if (decision._tag === "AskApproval") {
        const resolved = yield* approvals.awaitDecision(decision.approvalId)
        if (!resolved.approved) {
          return yield* Effect.fail(new ScopeDenied({ target: toolName, reason: `operator denied: ${resolved.note}` }))
        }
        permitToken = resolved.permitToken
      }

      // 3. Execute typed Rust gRPC service, then report outcome back to Rust circuit breakers
      return yield* exec(input, permitToken).pipe(
        Effect.tapBoth({
          onSuccess: (out) => mission.reportToolOutcome({ intentId: ctx.intentId, toolName, ok: true, fingerprint: hashOutput(out) }),
          onFailure: (err) => mission.reportToolOutcome({ intentId: ctx.intentId, toolName, ok: false, errorCode: String(err) }),
        }),
      )
    }).pipe(Effect.withSpan(`tool.${toolName}`))
```

### 4.3 Multi-Provider `LlmPool` Layer (`services/LlmPool.ts`)
Mirrors ARTEX's `llmpool`:
- Holds an ordered array of provider profiles (`Anthropic`, `OpenAI`, `Google Gemini`, `OpenRouter`, local `Ollama`), each with `windowTokens`, `priority`, and a shared `HealthRegistry` (`Ref<Map<ProfileId, HealthState>>` with exponential cooldowns on 429/5xx).
- **Context-window guard**: automatically skips any provider whose `windowTokens < estimatedInputTokens` instead of wasting a failing API call.
- **Worker rotation**: optional round-robin cursor (`Ref<number>`) assigns successive worker intents across healthy providers (`A → B → A → B`) for rate-limit headroom and diversity, while Planner stays pinned to the primary reasoning model.
- **Transparent failover**: wraps `@effect/ai` `LanguageModel.generateText` / `streamText` with `Effect.catchTags` so transient provider outages seamlessly fail over to the next healthy profile while `LlmRecorder` logs both the failed attempt and the recovery.

### 4.4 Worker Loop With `steerBox`, Lease Heartbeat & Graceful Wrap-Up (`roles/WorkerRole.ts`)
1. **Claim & Heartbeat**: `Effect.scoped` forks a lease-heartbeat fiber (`Schedule.spaced("15 seconds")`) that dies automatically when the worker finishes or is interrupted.
2. **Pre-Turn Drain**: Before every model turn, drains `steerBox` (`Queue.takeAll`) and appends any operator/planner steering notes into the conversation.
3. **Untrusted Output Framing**: All target-derived tool results come back from Rust `MissionService` already wrapped in per-mission nonce delimiters (`<<<ABLEWORK_DATA_<nonce>>>>...<<<END_ABLEWORK_DATA_<nonce>>>>`) alongside a system-prompt invariant that treats anything inside those tags as inert data.
4. **Snapshot Publishing**: After each complete turn (never mid-stream or with orphaned tool calls), publishes an immutable structured copy to `SubscriptionRef<ContextSnapshot>` so `/btw` side questions can inspect it immediately.
5. **Budget Wrap-Up Catch**: On `BudgetWrapUp`, catches the tag once and runs a final turn with `wrapupTools` (`record_fact`, `record_coverage`, `upsert_hypothesis`, `propose_finding`) so findings and negative coverage are always persisted before exit.

### 4.5 Independent Retester Role (`roles/RetesterRole.ts`)
- Subscribes to `MissionEvent::FindingProposed`.
- Spawns a **brand-new context** (never inheriting the Worker's reasoning chain!) with only:
  - Target scope & finding claim
  - Pinned `Vault` / `Traffic` evidence references
  - `Traffic.ReplayRequest` + `Traffic.DiffExchanges` + `Canary` + `Dossier.SetVerification` / `RecordCounterevidence` tools
- Attempts independent verification:
  - Confirmed → upgrades `PoeLevel` (`BehavioralProof` / `ExploitVerified`) + pins new exchange/canary proof in `crates/dossier`.
  - Fails → explicitly records `counterevidence` and downgrades or marks `Refuted` / `Inconclusive`.

---

## 5. End-to-End Observability & Developer Experience

- **Cross-language tracing**: Effect's `@effect/opentelemetry` injects W3C `traceparent` metadata into every gRPC request; Rust `crates/services` extracts it into `tracing` spans. One trace ID follows `Planner → Worker → Mission.Authorize → Probe.RunAuthMatrix → Traffic.Replay → Graph.UpsertBatch`.
- **Testability via Effect `Layer`s**: Every external dependency (`LlmPool`, `CoreClients`, `ApprovalHub`, `Clock`) is a swappable `Layer` — full Planner/Worker/Breaker/Approval/WrapUp tests run deterministically in milliseconds with zero LLM API calls using mock `LanguageModel` layers and `TestClock`!
- **Single-binary deployment option**: Even though the orchestrator is TypeScript, `bun build --compile` can bundle it into a standalone executable alongside the Rust `services` binary (or run side-by-side in Docker Compose).

---

## 6. Open Questions for Discussion

1. **Repo location**: Should this Effect-TS orchestrator live in your existing TypeScript repo (`/home/drktgh/github/drktgh/zeitgeist`, e.g. `packages/pilot` or `apps/pilot`), or as a sibling folder/repo importing `.proto` definitions from `ablework/core/crates/proto`?
2. **gRPC transport for Bun + Effect**: Use **`@connectrpc/connect-node` + `@bufbuild/protobuf`** (HTTP/2 gRPC directly against Tonic in `crates/services`, cleanest TypeScript types!) or add a thin Connect/gRPC-Web layer on `tonic` (`tonic-web`) so the browser UI can talk directly to `services` too? *(Using `connect-node` for the Bun orchestrator + `@effect/rpc` or `tonic-web` for the browser UI is super clean.)*
3. **Durability level for v1**: Start with in-memory Effect `Fiber` + `Deferred` + Rust `MissionService` SQLite checkpointing (simple, zero extra infra, resumes cleanly from `MissionService`'s persisted intents/approvals on restart!), and optionally layer `@effect/workflow` later if you ever distribute workers across multiple hosts?
4. **External MCP interop**: Should the Effect orchestrator also act as an **MCP client** (like ARTEX's `mcphttp/` so workers can call Playwright MCP or Ghidra MCP alongside native `ablework/core` gRPC tools)?
