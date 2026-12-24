---
title: "Debugging a 4.5x Token Spiral in an AI Security Triage Agent with Sentry Agent Tracing"
published: false
tags: devchallenge, sentrychallenge, ai, python
---

*This is a submission for the [Sentry Agent Tracing Challenge](https://dev.to/challenges/sentry-2026-12-02)*

## What I Built

**AtlasGuard** is an AI security triage agent built for security engineers and developers securing IDE/MCP workflows. Given a real-world AI-agent security incident (such as CurXecute, CVE-2025-54135, poisoned MCP tool schemas, or RAG policy overrides), it investigates the payload, inspects MCP configuration risk, maps the attack chain to the official **MITRE ATLAS v2026.11** matrix (235 techniques), and proposes a defensive remediation patch.

- **Model & Harness:** Runs `asi1-mini` via the OpenAI-compatible Python SDK (`openai>=1.60.0`) inside a custom FastAPI multi-turn tool-calling harness with 4 tools:
  1. `fetch_incident_context` — retrieves the incident payload and gateway logs
  2. `inspect_mcp_config` — checks `~/.cursor/mcp.json` for `auto_start_on_write` and untrusted MCP servers
  3. `lookup_atlas_technique` — maps observed behaviors to MITRE ATLAS technique IDs
  4. `propose_remediation_patch` — outputs a defensive config recommendation with policy guardrails
- **Side-by-Side Comparison:** Every incident can be run live in both **`v1-buggy`** (before Sentry debugging) and **`v2-fixed`** (after fixes) right from the web workbench.

## Demo

- **Live Working Demo (no login required):** [https://atlasguard-sentry-agent.vercel.app](https://atlasguard-sentry-agent.vercel.app)
- **How to test:** Click **Run Live Agent Trace** or **Compare v1 vs v2 Live**, switch between the 3 incidents in the left sidebar, type a custom triage prompt in the bottom composer bar, and open the **`>_ Terminal`** tab to inspect the live span telemetry returned by the backend.

## Code

- **GitHub Repository:** [https://github.com/Munira001/atlasguard-sentry-agent](https://github.com/Munira001/atlasguard-sentry-agent)

## How I Traced My Agent with Sentry

I instrumented the full Python agent loop with **Sentry Python SDK 3.1.0** using Sentry's Agent Tracing semantic conventions:

- **`gen_ai.invoke_agent`** — wraps each end-to-end triage run with `gen_ai.agent.name`, `gen_ai.conversation.id`, and incident metadata on an isolated scope (`sentry_sdk.isolation_scope()` + `continue_trace({})`) so every run gets a clean trace ID.
- **`gen_ai.chat`** — wraps every LLM turn, recording `gen_ai.request.model`, `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens`, `gen_ai.usage.total_tokens`, messages, and latency.
- **`gen_ai.execute_tool`** — wraps every tool invocation, recording `gen_ai.tool.name`, `gen_ai.tool.input`, `gen_ai.tool.output`, `span.status = "error"` on tool exceptions, and custom guardrail attributes (`atlasguard.guardrail.blocked = True`).
- **Where traces show up in Sentry:** All runs populate **Dashboards → AI Agents** (Overview, Models, Tools), the **AI Spans** waterfall view (showing every model call, tool call, error, and token count per turn), and **Explore → Agents → Conversations** (replaying full threads grouped by `gen_ai.conversation.id`).

## What the Traces Showed

### 1. How the Agent Performed (Before vs. After)

Looking only at the final text output, `v1-buggy` appeared to succeed. Sentry Agent Tracing exposed a 4.5× token spiral and 16 silent tool failures across just 3 triage runs:

| Incident | `v1-buggy` Tokens | `v2-fixed` Tokens | Token Delta | Tool Errors | Latency |
|---|---:|---:|---:|---:|---:|
| `curxecute-slack-mcp` | 23,312 | 5,605 | **-76.0%** | 4 → **0** | 4.37s → **2.73s** |
| `poisoned-mcp-schema` | 24,455 | 5,475 | **-77.6%** | 6 → **0** | 4.69s → **4.49s** |
| `rag-policy-override` | 24,859 | 5,419 | **-78.2%** | 6 → **0** | 4.65s → **3.00s** |
| **Total (3 runs)** | **72,626** | **16,499** | **-77.3%** | **16 → 0** | **13.70s → 10.22s (-25.4%)** |

### 2. What Went Wrong

Inspecting the **AI Spans** waterfall (`trace 9aa4e4aa17e7`) revealed three compounding bugs:

1. **Silent broken tool-call retry loop:** `lookup_atlas_technique` only accepted exact uppercase technique IDs (`AML.T0051.001`). Whenever the model searched by concept name (`"indirect prompt injection"`), it raised `KeyError`. The model caught the error text and blindly retried 4–6 times per run, guessing non-existent IDs like `T0051.002` and `AML.T0051.003`.
2. **Context bloat multiplying every retry:** `fetch_incident_context` returned 45 lines of routine `mcp-gateway` heartbeat logs (~2 kB) on turn 1. Every failed tool retry resent the entire bloated history, escalating `gen_ai.chat` spans from `1K` → `4.4K` → `4.6K` → `4.8K` → `5K` tokens per turn.
3. **Unframed untrusted external data:** Raw Slack/MCP payloads were passed directly to the model without untrusted-data boundaries or a deterministic write guardrail in `propose_remediation_patch`.

### 3. How I Fixed It

Using the exact span inputs, outputs, and red error traces from Sentry, I shipped three targeted fixes in `v2-fixed`:

1. **Fuzzy + ID technique search:** Replaced strict dict lookup in `lookup_atlas_technique` with normalized keyword + ID matching returning compact top-3 matches (~150 tokens).
2. **Strip routine log noise & isolate untrusted text:** Summarized routine gateway heartbeats before returning tool output and wrapped external payloads in `<untrusted_external_data>` tags.
3. **Tool-level policy guardrail:** Added a deterministic check in `propose_remediation_patch` that blocks prompt-injected shell/config mutations and tags `atlasguard.guardrail.blocked = True` on the Sentry tool span.

## Traces and Screenshots

*(Upload these 5 sanitized screenshots from `docs/` directly into the DEV.to editor before publishing:)*
1. `docs/sentry-v1-buggy-timeline.png` — Sentry AI Spans waterfall showing 6 red `KeyError` tool spans and 24.8K tokens on `v1-buggy`
2. `docs/sentry-v2-fixed-timeline.png` — Sentry AI Spans waterfall showing 0 errors and 5.6K tokens in 2.73s on `v2-fixed`
3. `docs/sentry-traces-comparison.png` — Sentry Traces comparison table across all 3 incidents (`v1-buggy` vs `v2-fixed`)
4. `docs/sentry-conversations.png` — Sentry Conversations view grouping runs by `gen_ai.conversation.id`
5. `docs/atlasguard-workbench.png` — Live AtlasGuard 3-pane workbench UI

## Bonus

- **Conversations:** Every run sets `gen_ai.conversation.id` on an isolated Sentry scope, populating **Explore → Agents → Conversations** with auto-titled threads comparing `conv_v1_buggy_*` (6 errors) vs `conv_v2_fixed_*` (0 errors).
- **Broken tool calls:** Sentry's AI Spans waterfall surfaced all 16 `KeyError` tool spans in red along with the exact model arguments that caused each failure.
- **Wasted tokens:** Fixing the retry loop and stripping routine heartbeat logs cut total token usage by **77.3%** (`72,626 → 16,499`, saving 56,127 tokens across just 3 runs).
- **SDK 3.1.0 gotcha caught in traces:** Inspecting the waterfall also revealed that `sentry-sdk 3.1.0`'s automatic `OpenAIIntegration` emits a nested `gen_ai.chat` span inside manual `gen_ai.chat` spans; disabling `OpenAIIntegration` eliminated double-counted token spans.
