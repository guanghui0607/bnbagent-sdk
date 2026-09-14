"""Caller agent — invokes the deployed Portfolio Rebalancer AgentCore Runtime.

This is the developer-side companion to ``examples/deploy_real.py``. After
``BNBAGENT_REAL_DEPLOY=1 examples/deploy_real.py`` finishes, the rendered
stack emits a ``RuntimeArn`` CFN output. Pass that ARN here and this script:

  1. Builds a small portfolio-rebalance request matching the runtime's input
     contract (``description`` is a JSON-encoded ``positions`` + ``targets``).
  2. Calls ``bedrock-agentcore.invoke_agent_runtime`` with the runtime ARN
     and the request as the ``payload`` blob.
  3. Decodes the streaming response and pretty-prints the runtime's reply.

Usage:

    # ARN comes from the [deploy] CFN output of examples/deploy_real.py:
    AWS_REGION=us-west-2 \\
    RUNTIME_ARN=arn:aws:bedrock-agentcore:us-west-2:123456789012:runtime/portfolio_rebalancer-XXXX \\
        uv run python examples/portfolio-rebalancer/call_runtime.py

    # Or read it directly from the build dir's cdk-outputs.json:
    AWS_REGION=us-west-2 BUILD_DIR=/path/to/build \\
        uv run python examples/portfolio-rebalancer/call_runtime.py

The script exits non-zero if the runtime returns a non-2xx status. On
success it prints the JSON the runtime returned (the ``actions`` and
``rationale`` keys, exactly what ``process_task`` builds in agent.py).
"""

from __future__ import annotations

import json
import logging
import os
import sys
import uuid
from pathlib import Path

import boto3

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s: %(message)s")
log = logging.getLogger("call_runtime")


SAMPLE_REQUEST = {
    "positions": [
        {"symbol": "BNB", "amount_usd": 6000.0, "volatility_30d": 0.04},
        {"symbol": "BTCB", "amount_usd": 4000.0, "volatility_30d": 0.03},
        {"symbol": "ETH", "amount_usd": 2000.0, "volatility_30d": 0.045},
    ],
    "targets": [
        {"symbol": "BNB", "weight": 0.4},
        {"symbol": "BTCB", "weight": 0.4},
        {"symbol": "ETH", "weight": 0.2},
    ],
}


def _resolve_runtime_arn() -> str:
    """Pick up the ARN from RUNTIME_ARN env var or BUILD_DIR/cdk-outputs.json."""
    arn = os.getenv("RUNTIME_ARN")
    if arn:
        return arn
    build_dir = os.getenv("BUILD_DIR")
    if not build_dir:
        raise SystemExit(
            "Set RUNTIME_ARN=<arn> or BUILD_DIR=<path-to-build-dir> "
            "(the dir from `bnbagent deploy plan`)."
        )
    candidates = [
        Path(build_dir) / "cdk-outputs.json",
        Path(build_dir) / ".cdk-internal" / "cdk-outputs.json",
    ]
    for p in candidates:
        if p.is_file():
            outputs = json.loads(p.read_text())
            for stack, kv in outputs.items():
                if "RuntimeArn" in kv:
                    log.info("[setup] read RuntimeArn from %s (stack %s)", p, stack)
                    return kv["RuntimeArn"]
    raise SystemExit(
        f"could not find RuntimeArn in any cdk-outputs.json under {build_dir}"
    )


def _drain_response(stream) -> bytes:
    """Read the StreamingBody from invoke_agent_runtime to bytes."""
    if hasattr(stream, "read"):
        return stream.read()
    if isinstance(stream, (bytes, bytearray)):
        return bytes(stream)
    return b"".join(chunk for chunk in stream)


def main() -> int:
    region = os.getenv("AWS_REGION", "us-west-2")
    runtime_arn = _resolve_runtime_arn()
    log.info("[setup] region=%s arn=%s", region, runtime_arn)

    client = boto3.client("bedrock-agentcore", region_name=region)

    payload = {"description": json.dumps(SAMPLE_REQUEST)}
    payload_bytes = json.dumps(payload).encode("utf-8")
    session_id = f"call-runtime-{uuid.uuid4().hex}"  # AgentCore requires >= 33 chars

    log.info("[invoke] session=%s payload=%d bytes", session_id, len(payload_bytes))
    resp = client.invoke_agent_runtime(
        agentRuntimeArn=runtime_arn,
        runtimeSessionId=session_id,
        contentType="application/json",
        accept="application/json",
        payload=payload_bytes,
    )

    status = resp.get("statusCode")
    body = _drain_response(resp["response"])
    log.info("[invoke] statusCode=%s response=%d bytes", status, len(body))

    if status is None or int(status) >= 300:
        sys.stderr.write(body.decode("utf-8", errors="replace") + "\n")
        return 1

    try:
        parsed = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        log.warning("[invoke] response was not JSON; printing raw")
        sys.stdout.write(body.decode("utf-8", errors="replace") + "\n")
        return 0

    print(json.dumps(parsed, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
