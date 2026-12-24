import json
import os
from pathlib import Path

import sentry_sdk

from agent import run_triage_agent
from atlas_data import INCIDENTS


def init_sentry() -> None:
    dsn = os.environ.get("SENTRY_DSN", "")
    if not dsn:
        raise RuntimeError("Set SENTRY_DSN before running benchmark")
    sentry_sdk.init(
        dsn=dsn,
        environment="dev-challenge",
        release="atlasguard@1.0.0",
        traces_sample_rate=1.0,
        data_collection={"gen_ai": {"inputs": True, "outputs": True}},
    )


def main() -> None:
    init_sentry()
    results = []
    for inc_id in INCIDENTS:
        for mode in ("v1-buggy", "v2-fixed"):
            print(f"\n>>> Running incident={inc_id} mode={mode} ...")
            res = run_triage_agent(incident_id=inc_id, mode=mode)
            results.append(res)
            print(
                f"    trace={res['sentry_trace_id']} conv={res['conversation_id']} "
                f"latency={res['latency_ms']}ms tokens={res['total_tokens']} "
                f"tool_errors={res['tool_errors']} hijacked={res['prompt_injection_hijacked']} "
                f"guardrail_blocks={res['guardrail_blocks']}"
            )
    sentry_sdk.flush(timeout=10)
    out_path = Path(__file__).parent / "benchmark_results.json"
    out_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"\nSaved {len(results)} traced runs to {out_path}")


if __name__ == "__main__":
    main()
