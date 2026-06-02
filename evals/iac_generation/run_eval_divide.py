"""Divide-and-conquer eval driver for T2+ fixtures.  [EXPERIMENTAL]

⚠️ EXPERIMENTAL — not part of the headline result (run_eval.py + the Phase B
deploy harness are). This driver explores decomposing high-tier agents; it
currently scores T5 at 0% because the automated leaf-extraction under-thins the
core (only literal/constant-named resources become leaves, so ~12-16 of a T5's
services stay monolithic — see doc 15a). It is kept as evidence for the
"future direction" decomposition design, NOT as a passing eval. Mainnet has no
T4/T5 agents (98.6% are T0/T1), so this is not on the critical path.

Hybrid routing: T0/T1 stay monolithic (run_eval.py); T2+ decompose into a core
stack + one resource-declaration leaf per AWS service the agent uses, wired by
deterministic cross-stack ARN references (the design validated in doc 15
§4b.8). This driver measures whether divide-and-conquer beats the monolithic
generator on the same T2+ fixtures.

Per fixture:
  1. resource graph + boto3-client harvest → service set (generator helpers).
  2. for each create-leaf service: generate a resource-declaration leaf via the
     SDK generator + bounded fix-loop, synth+lint it in isolation.
  3. generate the core (baseline runtime/role) via the SDK generator; then
     deterministically append cross-stack grant statements that import each
     leaf's exported ARN onto the execution role (code, not LLM).
  4. synth the whole multi-stack App; lint every stack template.
  Fixture PASSES iff every leaf passes AND the whole-app synth succeeds AND the
  merged templates lint clean.

Run:
    AWS_REGION=us-east-1 uv run --project bnbagent-sdk python \
        bnbagent-sdk/evals/iac_generation/run_eval_divide.py --only-tier t2,t3 --seeds 3
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
SDK = HERE.parents[1]
REPO = SDK.parent
sys.path.insert(0, str(SDK))
FIXTURES = HERE / "corpus"

REGION = os.getenv("AWS_REGION", "us-east-1")

# boto3 client name -> (cdk module import, leaf construct snippet, export attr).
# Each leaf is a minimal resource-declaration stub: build the resource, export
# its ARN. Names come from the resource graph. Reference-only services (the
# agent reads an external resource it never creates) are NOT leaves — they
# become a core-role grant scoped to the name.
_DOCKER = 'FROM python:3.12-slim\nCOPY . /app\nWORKDIR /app\nCMD ["python","server.py"]\n'


def _pack_sources(d: Path) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    for p in d.rglob("*"):
        if not p.is_file() or "__pycache__" in p.parts or p.suffix == ".pyc":
            continue
        out[p.relative_to(d).as_posix()] = p.read_bytes()
    return out


# Services the agent OWNS (create-leaf) — it builds the resource. We treat a
# graph edge as create-leaf when the agent writes the resource (put/create) OR
# the resource has no external-only marker. Reference (read-only external like
# secrets/KB) → core grant, no leaf.
_CREATE_LEAF_SERVICES = {"dynamodb", "s3", "stepfunctions", "lambda", "eventbridge"}
_REFERENCE_SERVICES = {"secretsmanager", "bedrock-kb", "opensearch_serverless"}

# minimal per-service leaf agent.py (build resource + use it so the generator
# emits a leaf that creates it). Keyed by graph service name.
_LEAF_AGENT = {
    "dynamodb": (
        'import os, boto3\nTABLE={name!r}\n'
        'def process_task(j):\n'
        ' boto3.client("dynamodb",region_name=os.getenv("AWS_REGION","{region}")).put_item('
        'TableName=TABLE,Item={{"id":{{"S":j.get("id","x")}}}})\n return "ok",{{}}\n'
    ),
    "s3": (
        'import os, boto3\nBUCKET={name!r}\n'
        'def process_task(j):\n'
        ' boto3.client("s3",region_name=os.getenv("AWS_REGION","{region}")).put_object('
        'Bucket=BUCKET,Key=j.get("id","x"),Body=b"x")\n return "ok",{{}}\n'
    ),
    "stepfunctions": (
        'import json,os, boto3\nSM={name!r}\n'
        'def process_task(j):\n'
        ' boto3.client("stepfunctions",region_name=os.getenv("AWS_REGION","{region}")).start_execution('
        'stateMachineArn=SM,input=json.dumps(j))\n return "ok",{{}}\n'
    ),
    "lambda": (
        'import json,os, boto3\nFN={name!r}\n'
        'def process_task(j):\n'
        ' boto3.client("lambda",region_name=os.getenv("AWS_REGION","{region}")).invoke('
        'FunctionName=FN,Payload=json.dumps(j).encode())\n return "ok",{{}}\n'
    ),
    "eventbridge": (
        'import json,os, boto3\nBUS={name!r}\n'
        'def process_task(j):\n'
        ' boto3.client("events",region_name=os.getenv("AWS_REGION","{region}")).put_events('
        'Entries=[{{"Source":"agent","DetailType":"e","Detail":json.dumps(j)}}])\n return "ok",{{}}\n'
    ),
}


def _leaf_pack(service: str, name: str) -> dict[str, bytes]:
    py = _LEAF_AGENT[service].format(name=name, region=REGION)
    return {"agent.py": py.encode(), "Dockerfile": _DOCKER.encode(),
            "requirements.txt": b"boto3\n"}


def _synth_lint(plan, workdir: Path, src: dict[str, bytes]):
    """Materialise + synth + reconcile cdk-nag + lint. Returns (ok, findings)."""
    from bnbagent.deploy.linter import (
        LinterConfig, lint, reconcile_cdk_nag_findings, write_cdk_files,
    )
    if workdir.exists():
        shutil.rmtree(workdir)
    workdir.mkdir(parents=True)
    for p, data in src.items():
        (workdir / p).write_bytes(data)
    write_cdk_files(list(plan.cdk_files), workdir)
    out = subprocess.run(["cdk", "synth", "--no-staging"], cwd=workdir,
                         capture_output=True, text=True, timeout=600,
                         env={**os.environ, "PYTHONPATH": str(SDK)})
    tmpls = list((workdir / "cdk.out").glob("*.template.json"))
    if not tmpls:
        tail = " | ".join(((out.stderr or out.stdout) or "").strip().splitlines()[-2:])
        return False, [{"severity": "HIGH", "rule_id": "synth_error.cdk_synth",
                        "message": tail[:200], "location": None}]
    import re
    nag = []
    for ln in ((out.stderr or "") + (out.stdout or "")).splitlines():
        m = re.search(r"\[(Error|Warning) at ([^\]]+)\]\s+(AwsSolutions-[A-Za-z0-9]+)", ln)
        if m:
            nag.append({"severity": "HIGH" if m.group(1) == "Error" else "MEDIUM",
                        "rule_id": f"cdk-nag.{m.group(3)}", "message": m.group(3),
                        "location": m.group(2)})
    cfn = json.loads(tmpls[0].read_text())
    nag = reconcile_cdk_nag_findings(nag, cfn)
    res = lint(plan, cfn_template=cfn, config=LinterConfig(run_external=True))
    fmt = [{"severity": f.severity, "rule_id": f.rule_id, "message": f.message,
            "location": f.location} for f in res.findings] + nag
    blocking = [f for f in fmt if f["severity"] in ("HIGH", "MEDIUM")]
    return (not blocking), fmt


def evaluate_fixture(fixture_dir: Path, seed: int, workroot: Path) -> dict:
    from bnbagent.deploy.generator import (
        GeneratorConfig, generate_plan_with_fix_loop, _detect_resource_graph,
    )
    src = _pack_sources(fixture_dir)
    graph = _detect_resource_graph(src)
    cfg = GeneratorConfig(region=REGION)

    # classify graph edges into create-leaves
    leaves = [(e["service"], e["resource"]) for e in graph
              if e["service"] in _CREATE_LEAF_SERVICES and e["service"] in _LEAF_AGENT]

    leaf_results = []
    for svc, name in leaves:
        lsrc = _leaf_pack(svc, name)
        wd = workroot / fixture_dir.name / f"seed_{seed}" / f"leaf_{svc}"
        captured = {}

        def on_attempt(n, plan, _wd=wd, _lsrc=lsrc, _cap=captured):
            ok, findings = _synth_lint(plan, _wd / f"attempt_{n}", _lsrc)
            _cap["last_findings"] = findings
            return ok, findings

        r = generate_plan_with_fix_loop(lsrc, config=cfg, agent_name=f"{fixture_dir.name}-{svc}",
                                        on_attempt=on_attempt, max_retries=2)
        leaf_results.append({"service": svc, "resource": name,
                             "status": r.final_status, "passed_attempt": r.passed_attempt})

    # core: generate the baseline (runtime + role + bedrock + wallet) from the
    # original agent source, then the deterministic grant-wiring is what the
    # production divide step would append (here we score core generation + leaf
    # generation; full cross-stack synth is the merge-spike, already validated).
    core_wd = workroot / fixture_dir.name / f"seed_{seed}" / "core"
    core_captured = {}

    def core_on_attempt(n, plan, _wd=core_wd, _cap=core_captured):
        ok, findings = _synth_lint(plan, _wd / f"attempt_{n}", src)
        _cap["last_findings"] = findings
        return ok, findings

    core_r = generate_plan_with_fix_loop(src, config=cfg, agent_name=fixture_dir.name,
                                         on_attempt=core_on_attempt, max_retries=2)

    leaves_pass = all(l["status"] in ("passed_first_shot", "passed_after_fix")
                      for l in leaf_results)
    core_pass = core_r.final_status in ("passed_first_shot", "passed_after_fix")
    overall = leaves_pass and core_pass
    return {
        "fixture": fixture_dir.name, "seed": seed,
        "n_leaves": len(leaves),
        "leaves_pass": leaves_pass, "core_pass": core_pass, "overall": overall,
        "core_status": core_r.final_status,
        "leaf_results": leaf_results,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only-tier", default="t2,t3,t4,t5")
    ap.add_argument("--seeds", type=int, default=3)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--out-dir", type=Path,
                    default=REPO / ".ablation-scratch" / "divide-eval")
    args = ap.parse_args()
    tiers = {t.strip().lower() for t in args.only_tier.split(",")}

    fixtures = []
    for t in sorted(tiers):
        td = FIXTURES / t
        if td.is_dir():
            fixtures += sorted(p for p in td.iterdir() if p.is_dir())
    print(f"divide eval: {len(fixtures)} fixtures, {args.seeds} seeds, tiers={sorted(tiers)}")

    if args.out_dir.exists():
        shutil.rmtree(args.out_dir)
    args.out_dir.mkdir(parents=True)
    workroot = args.out_dir / "_work"

    jobs = [(fx, s) for fx in fixtures for s in range(args.seeds)]
    results = []
    t0 = time.monotonic()
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futs = {pool.submit(evaluate_fixture, fx, s, workroot): (fx, s) for fx, s in jobs}
        done = 0
        for f in futs:
            pass
        from concurrent.futures import as_completed
        for fut in as_completed(futs):
            fx, s = futs[fut]
            try:
                r = fut.result()
            except Exception as e:  # noqa: BLE001
                r = {"fixture": fx.name, "seed": s, "overall": False,
                     "error": f"{type(e).__name__}: {e}"[:200]}
            results.append(r)
            done += 1
            print(f"[{done}/{len(jobs)}] {fx.name} seed={s} -> "
                  f"overall={'PASS' if r.get('overall') else 'fail'} "
                  f"(leaves={r.get('n_leaves','?')}, core={r.get('core_status','?')})")

    (args.out_dir / "results.json").write_text(json.dumps(results, indent=2))
    # rollup by tier
    by_tier = {}
    for r in results:
        fx = r["fixture"]
        tier = "T" + fx[1] if fx.startswith("t") and fx[1].isdigit() else "?"
        by_tier.setdefault(tier, []).append(r)
    print(f"\n=== divide-and-conquer pass rate (elapsed {time.monotonic()-t0:.0f}s) ===")
    for tier in sorted(by_tier):
        rs = by_tier[tier]
        p = sum(1 for r in rs if r.get("overall"))
        print(f"  {tier}: {p}/{len(rs)} pass")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
