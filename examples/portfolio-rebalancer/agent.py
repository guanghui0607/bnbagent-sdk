"""Portfolio rebalancer — sample ERC-8004 agent for the BNBAgent deploy SDK.

The agent takes a held-position snapshot for a wallet on BSC and proposes a
rebalanced allocation toward a target weighting. Two computation paths:

  - With ``BEDROCK_MODEL_ID`` set, calls the AWS Bedrock runtime to ask an
    Anthropic Claude model to reason about volatility/correlation and pick
    weights. This is the path exercised when the agent is deployed via the
    BNBAgent SDK against AWS (the deploy plan provisions a Bedrock binding
    in :class:`bnbagent.deploy.BedrockSpec`).
  - Without Bedrock access, falls back to a deterministic mean-variance lite
    heuristic so the agent still answers locally during dev and tests.

The agent is built as an APEX job handler so it slots into the existing SDK
patterns. The deployable artefact is *this directory* — the deploy SDK packs
``agent.py`` + ``requirements.txt`` (+ Dockerfile if present) and ships it
to the BNB control-plane planner.
"""

from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass, field

logger = logging.getLogger("portfolio-rebalancer")
logging.basicConfig(level=logging.INFO)


# --------------------------------------------------------------------------- #
# Domain model                                                                 #
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class Position:
    symbol: str
    amount_usd: float
    volatility_30d: float  # 0..1 — daily stddev of log returns


@dataclass(frozen=True)
class TargetAllocation:
    symbol: str
    weight: float  # 0..1


@dataclass(frozen=True)
class RebalanceProposal:
    actions: list[dict[str, float]] = field(default_factory=list)
    rationale: str = ""
    method: str = "deterministic"


# --------------------------------------------------------------------------- #
# Deterministic fallback (no AWS calls)                                        #
# --------------------------------------------------------------------------- #

def _normalize(weights: dict[str, float]) -> dict[str, float]:
    total = sum(weights.values())
    if total <= 0:
        n = max(len(weights), 1)
        return {k: 1.0 / n for k in weights}
    return {k: v / total for k, v in weights.items()}


def deterministic_rebalance(
    positions: list[Position],
    targets: list[TargetAllocation],
) -> RebalanceProposal:
    """Volatility-tilted target weights with delta computation.

    Adjusts the user's targets by 1/volatility so high-vol assets get a
    smaller share, then computes per-symbol USD deltas. No external calls.
    """
    by_sym = {p.symbol: p for p in positions}
    total_usd = sum(p.amount_usd for p in positions) or 1.0
    target_map = {t.symbol: t.weight for t in targets}

    tilt = {
        sym: w / max(by_sym[sym].volatility_30d if sym in by_sym else 0.5, 0.05)
        for sym, w in target_map.items()
    }
    tilted = _normalize(tilt)

    actions: list[dict[str, float]] = []
    for sym, target_w in tilted.items():
        held = by_sym.get(sym)
        held_usd = held.amount_usd if held else 0.0
        target_usd = target_w * total_usd
        delta = target_usd - held_usd
        if abs(delta) >= 1.0:  # ignore dust
            actions.append(
                {"symbol": sym, "delta_usd": round(delta, 2), "target_weight": round(target_w, 4)}
            )

    return RebalanceProposal(
        actions=actions,
        rationale=(
            f"Tilted {len(target_map)} target weights by inverse 30-day volatility "
            f"and computed USD deltas against ${total_usd:,.0f} held."
        ),
        method="deterministic-vol-tilt",
    )


# --------------------------------------------------------------------------- #
# Bedrock path (when BEDROCK_MODEL_ID is set)                                  #
# --------------------------------------------------------------------------- #

_BEDROCK_PROMPT = """\
You are a portfolio rebalancer for BSC tokens. The user holds:
{positions_json}

They want to move toward these target weights:
{targets_json}

Total portfolio value (USD): {total_usd:.2f}

Return STRICT JSON with shape:
{{"actions":[{{"symbol":"...","delta_usd":<float>,"target_weight":<float>}}],
  "rationale":"<one sentence>"}}

Rules:
- Sum of all target_weight values must be 1.0 (within 0.01).
- delta_usd is positive to BUY, negative to SELL.
- Tilt weights down for assets with high volatility_30d.
- Skip dust trades smaller than $1.
"""


def bedrock_rebalance(
    positions: list[Position],
    targets: list[TargetAllocation],
    *,
    model_id: str,
    region: str,
) -> RebalanceProposal:
    """Call AWS Bedrock to produce a rebalance plan.

    Imports boto3 lazily so the deterministic path keeps working on a machine
    without AWS deps installed. Any error falls back to the deterministic plan.
    """
    try:
        import boto3  # type: ignore[import-not-found]
    except ImportError:
        logger.warning("boto3 not installed; falling back to deterministic")
        return deterministic_rebalance(positions, targets)

    client = boto3.client("bedrock-runtime", region_name=region)
    total_usd = sum(p.amount_usd for p in positions) or 1.0
    body = {
        "anthropic_version": "bedrock-2023-05-31",
        "max_tokens": 1024,
        "messages": [
            {
                "role": "user",
                "content": _BEDROCK_PROMPT.format(
                    positions_json=json.dumps(
                        [p.__dict__ for p in positions], sort_keys=True
                    ),
                    targets_json=json.dumps(
                        [t.__dict__ for t in targets], sort_keys=True
                    ),
                    total_usd=total_usd,
                ),
            }
        ],
    }

    resp = client.invoke_model(
        modelId=model_id,
        contentType="application/json",
        accept="application/json",
        body=json.dumps(body),
    )
    payload = json.loads(resp["body"].read())
    text = payload["content"][0]["text"]
    parsed = json.loads(text)
    return RebalanceProposal(
        actions=parsed.get("actions", []),
        rationale=parsed.get("rationale", ""),
        method=f"bedrock:{model_id}",
    )


# --------------------------------------------------------------------------- #
# Job handler                                                                  #
# --------------------------------------------------------------------------- #

def _parse_request(
    raw: str,
) -> tuple[list[Position], list[TargetAllocation]] | str:
    try:
        spec = json.loads(raw)
    except json.JSONDecodeError as e:
        return f"description is not valid JSON: {e}"
    positions = [Position(**p) for p in spec.get("positions", [])]
    targets = [TargetAllocation(**t) for t in spec.get("targets", [])]
    if not positions or not targets:
        return "positions and targets are both required"
    return positions, targets


def _compute_proposal(
    positions: list[Position], targets: list[TargetAllocation]
) -> RebalanceProposal:
    model_id = os.getenv("BEDROCK_MODEL_ID")
    if not model_id:
        return deterministic_rebalance(positions, targets)
    region = os.getenv("AWS_REGION", "us-west-2")
    try:
        return bedrock_rebalance(
            positions, targets, model_id=model_id, region=region
        )
    except Exception as e:
        logger.warning("bedrock call failed (%s); using deterministic", e)
        return deterministic_rebalance(positions, targets)


def process_task(job: dict) -> tuple[str, dict]:
    """APEX job entrypoint.

    Expects ``job["description"]`` to contain a JSON document with
    ``positions`` and ``targets`` lists. Returns the proposal as a JSON string
    plus metadata; the SDK uploads the response to storage and submits the
    hash on-chain.
    """
    parsed = _parse_request(job.get("description", ""))
    if isinstance(parsed, str):
        return json.dumps({"error": parsed}), {}
    positions, targets = parsed

    proposal = _compute_proposal(positions, targets)
    metadata = {
        "agent": "portfolio-rebalancer",
        "method": proposal.method,
        "n_actions": len(proposal.actions),
        "n_positions": len(positions),
    }
    body = json.dumps(
        {"actions": proposal.actions, "rationale": proposal.rationale}
    )
    return body, metadata


# --------------------------------------------------------------------------- #
# Local dev / smoke test                                                       #
# --------------------------------------------------------------------------- #

def _demo_job() -> dict:
    return {
        "description": json.dumps(
            {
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
        )
    }


if __name__ == "__main__":
    body, meta = process_task(_demo_job())
    print(json.dumps({"meta": meta, "body": json.loads(body)}, indent=2))
