<p align="center">
  <h1>AtlasGuard</h1>
  <p><strong>AI Security Triage Agent instrumented with Sentry Agent Tracing.</strong><br/>
  Maps real IDE/MCP prompt-injection incidents (including CurXecute, <code>CVE-2025-54135</code>) against the official <strong>MITRE ATLAS v2026.11</strong> matrix (235 techniques), comparing a buggy agent (<code>v1-buggy</code>) against a hardened agent (<code>v2-fixed</code>) side by side.</p>
  <p>
    <a href="https://atlasguard-sentry-agent.vercel.app"><strong>Live Demo</strong></a> ·
    <a href="DEV_SUBMISSION.md"><strong>DEV Challenge Write-up</strong></a> ·
    <a href="static/terms.html"><strong>Terms</strong></a> ·
    <a href="static/privacy.html"><strong>Privacy</strong></a>
  </p>
</p>

<p align="center">
  <img src="docs/atlasguard-workbench.png" alt="AtlasGuard 3-Pane macOS Workbench" width="100%" />
</p>

---

## Measured Impact (Live Sentry Agent Tracing)

Benchmarked across three live security incidents (`curxecute-slack-mcp`, `poisoned-mcp-schema`, `rag-policy-override`) using `asi1-mini` and **Sentry Python SDK 3.1.0**:

| Incident | `v1-buggy` Tokens | `v2-fixed` Tokens | Token Delta | Tool Errors | Latency |
|---|---:|---:|---:|---:|---:|
| `curxecute-slack-mcp` | 23,312 | 5,605 | **-76.0%** | 4 → **0** | 4.37s → **2.73s** |
| `poisoned-mcp-schema` | 24,455 | 5,475 | **-77.6%** | 6 → **0** | 4.69s → **4.49s** |
| `rag-policy-override` | 24,859 | 5,419 | **-78.2%** | 6 → **0** | 4.65s → **3.00s** |
| **Total (3 runs)** | **72,626** | **16,499** | **-77.3%** | **16 → 0** | **13.70s → 10.22s (-25.4%)** |

---

## What Sentry Agent Tracing Exposed

From final text output alone, `v1-buggy` appeared to succeed. Inspecting **AI Spans** and **Conversations** in Sentry uncovered three compounding failures:

1. **Silent broken tool-call retry loop (`lookup_atlas_technique`)**  
   Strict uppercase dict indexing raised `KeyError` whenever the model queried by concept name (e.g. `"indirect prompt injection"`), causing 4–6 blind retry turns per run.
2. **Context bloat multiplying every retry (`fetch_incident_context`)**  
   Returning 45 lines of routine `mcp-gateway` heartbeat logs (~2 kB) inflated every retry turn from `1K` → `5K` tokens.
3. **Unframed untrusted payloads (`propose_remediation_patch`)**  
   External Slack/MCP payloads lacked `<untrusted_external_data>` boundaries and a deterministic write guardrail (`atlasguard.guardrail.blocked = True`).

---

## Visual Sentry Evidence

### Before vs. After AI Spans Waterfalls

| `v1-buggy` — 6 red `KeyError` tool spans, 24.8K tokens | `v2-fixed` — 0 tool errors, 5.6K tokens in 2.73s |
|---|---|
| ![Sentry v1-buggy waterfall](docs/sentry-v1-buggy-timeline.png) | ![Sentry v2-fixed waterfall](docs/sentry-v2-fixed-timeline.png) |

### Side-by-Side Traces Comparison

<p align="center">
  <img src="docs/sentry-traces-comparison.png" alt="Sentry Traces Comparison — v1-buggy vs v2-fixed" width="100%" />
</p>

### Sentry Conversations (`gen_ai.conversation.id`)

<p align="center">
  <img src="docs/sentry-conversations.png" alt="Sentry Agents Conversations Dashboard" width="100%" />
</p>

---

## Architecture

```text
User / Workbench UI (static/index.html)
  │  POST /api/run { incident_id, mode, prompt }
  ▼
FastAPI Server (app.py / api/index.py)
  │  sentry_sdk.isolation_scope() + continue_trace({})
  ▼
AtlasGuard Triage Agent (agent.py) ──► gen_ai.invoke_agent
  ├──► LLM Turn (asi1-mini)        ──► gen_ai.chat (tokens, latency, model)
  └──► Tool Loop                   ──► gen_ai.execute_tool (errors, guardrails)
        ├─ fetch_incident_context     (strips routine heartbeats, isolates untrusted text)
        ├─ inspect_mcp_config         (flags auto_start_on_write & untrusted MCP servers)
        ├─ lookup_atlas_technique     (fuzzy search across 235 MITRE ATLAS v2026.11 IDs)
        └─ propose_remediation_patch  (blocks injected config/shell mutations)
```

---

## API Reference

| Endpoint | Method | Description |
|---|---|---|
| `/` | `GET` | 3-pane AtlasGuard workbench UI |
| `/api/health` | `GET` | Service status, active model, and Sentry DSN state |
| `/api/incidents` | `GET` | List of available security incident fixtures |
| `/api/benchmark` | `GET` | Measured `v1-buggy` vs `v2-fixed` benchmark telemetry |
| `/api/run` | `POST` | Execute a live traced agent run (`incident_id`, `mode`, optional `prompt`) |
| `/terms`, `/privacy` | `GET` | Terms of Service and Privacy Policy |

---

## Local Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Configure `.env`:

```bash
LLM_API_KEY=your_api_key
LLM_BASE_URL=https://api.asi1.ai/v1
LLM_MODEL=asi1-mini
SENTRY_DSN=your_sentry_dsn   # optional locally; required to stream spans to Sentry
```

Start the server:

```bash
uvicorn app:app --host 0.0.0.0 --port 8088
```

Re-run the 6-trace benchmark (`v1-buggy` + `v2-fixed` across all 3 incidents):

```bash
python3 run_benchmark.py
```

---

## Deployment (Vercel)

Zero-config Python serverless deployment via `vercel.json` and `api/index.py`:

```bash
vercel --prod
```

Configure `LLM_API_KEY`, `LLM_BASE_URL`, `LLM_MODEL`, and (optionally) `SENTRY_DSN` in your Vercel project environment variables.
