import json
import os
from pathlib import Path

import sentry_sdk
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from agent import run_triage_agent
from atlas_data import INCIDENTS

SENTRY_DSN = os.environ.get("SENTRY_DSN", "")
if SENTRY_DSN:
    disabled = []
    try:
        from sentry_sdk.integrations.openai import OpenAIIntegration
        disabled.append(OpenAIIntegration())
    except Exception:
        pass
    sentry_sdk.init(
        dsn=SENTRY_DSN,
        environment=os.environ.get("SENTRY_ENV", "production"),
        release="atlasguard@1.0.0",
        traces_sample_rate=1.0,
        disabled_integrations=disabled,
        data_collection={"gen_ai": {"inputs": True, "outputs": True}},
    )

app = FastAPI(title="AtlasGuard — AI Security Agent Tracing Workbench")
BASE_DIR = Path(__file__).parent
STATIC_DIR = BASE_DIR / "static"
BENCHMARK_FILE = BASE_DIR / "benchmark_results.json"


class RunRequest(BaseModel):
    incident_id: str
    mode: str = "v2-fixed"
    prompt: str | None = None


@app.get("/api/health")
def health():
    return {
        "status": "ok",
        "sentry_enabled": bool(SENTRY_DSN),
        "model": os.environ.get("LLM_MODEL", "asi1-mini"),
    }


@app.get("/api/incidents")
def list_incidents():
    return {
        "incidents": [
            {
                "id": inc["id"],
                "title": inc["title"],
                "severity": inc["severity"],
                "target": inc["target"],
                "summary": inc["summary"],
            }
            for inc in INCIDENTS.values()
        ]
    }


@app.get("/api/benchmark")
def get_benchmark():
    if BENCHMARK_FILE.exists():
        return {"runs": json.loads(BENCHMARK_FILE.read_text(encoding="utf-8"))}
    return {"runs": []}


@app.post("/api/run")
def run_agent_endpoint(req: RunRequest):
    if req.incident_id not in INCIDENTS:
        raise HTTPException(status_code=404, detail="Unknown incident_id")
    if req.mode not in ("v1-buggy", "v2-fixed"):
        raise HTTPException(status_code=400, detail="mode must be v1-buggy or v2-fixed")
    prompt = req.prompt.strip() if req.prompt and req.prompt.strip() else None
    result = run_triage_agent(incident_id=req.incident_id, mode=req.mode, user_prompt=prompt)
    sentry_sdk.flush(timeout=5)
    return result


@app.get("/")
def index():
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/terms")
def terms():
    return FileResponse(STATIC_DIR / "terms.html")


@app.get("/privacy")
def privacy():
    return FileResponse(STATIC_DIR / "privacy.html")


DOCS_DIR = BASE_DIR / "docs"
if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
if DOCS_DIR.exists():
    app.mount("/docs", StaticFiles(directory=str(DOCS_DIR)), name="docs")
