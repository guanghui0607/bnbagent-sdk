"""Phase B: REAL cdk deploy + invoke, to measure deploy success rate.

The 250-job final eval scores synth+lint only. This measures the layer synth
can't: does a lint-passing plan actually DEPLOY to AWS and respond to an
invoke. Per doc 15 §2.4. Sampled on T0/T1 (98.6% of real mainnet agents).

Per fixture:
  1. generate the plan (real LLM, fix-loop) — same as run_eval.
  2. materialise cdk_files + the agent's agent.py + the proven server.py +
     Dockerfile into a build dir.
  3. cdk deploy --all  (real resources in $AWS_ACCOUNT_ID / $AWS_REGION).
  4. invoke_agent_runtime on the deployed runtime; check 2xx.
  5. cdk destroy --all (wallet KMS retained by design).

A fixture is deploy-PASS iff deploy succeeds AND invoke returns 2xx.

Run (account + region come from the environment / .env — never hard-coded):
    AWS_REGION=us-east-1 AWS_ACCOUNT_ID=<your-account> \
        uv run --project bnbagent-sdk python \
        bnbagent-sdk/evals/iac_generation/run_phase_b_deploy.py
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
SDK = HERE.parents[1]
REPO = SDK.parent
sys.path.insert(0, str(SDK))
FIXTURES = HERE / "corpus"
SERVER_PY = SDK / "examples" / "portfolio-rebalancer" / "server.py"


def _load_dotenv() -> None:
    """Load bnbagent-sdk/.env (gitignored) into os.environ if present.

    Account id + region live there, never hard-coded. Existing env vars win,
    so an inline `AWS_ACCOUNT_ID=... python ...` still overrides the file.
    """
    env_file = SDK / ".env"
    if not env_file.exists():
        return
    for line in env_file.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        os.environ.setdefault(key.strip(), val.strip())


_load_dotenv()
REGION = os.getenv("AWS_REGION", "us-east-1")

# T0×3 + T1×3 — the 98.6% real-agent band.
SAMPLE = [
    "t0/t0-02-bedrock-with-logs-only",
    "t0/t0-05-bedrock-haiku-only",
    "t0/t0-06-bedrock-sonnet-only",
    "t1/t1-01-minimal-summarizer",
    "t1/t1-02-portfolio-rebalancer",
    "t1/t1-05-wallet-only-signer",
]
OUT = REPO / ".ablation-scratch" / "phase-b"
_DEPLOY_DOCKER = (
    "FROM public.ecr.aws/docker/library/python:3.12-slim\n"
    "WORKDIR /app\nCOPY requirements.txt /app/\n"
    "RUN pip install --no-cache-dir -r requirements.txt\n"
    "COPY . /app/\nEXPOSE 8080\nCMD [\"python\", \"server.py\"]\n"
)


def _pack(d: Path) -> dict[str, bytes]:
    out = {}
    for p in d.rglob("*"):
        if p.is_file() and "__pycache__" not in p.parts and p.suffix != ".pyc":
            out[p.relative_to(d).as_posix()] = p.read_bytes()
    return out


def _gen_and_synth(fx: Path, wd: Path) -> tuple[bool, str]:
    """Generate plan via fix-loop; materialise deployable build dir. Returns (ok, note)."""
    from bnbagent.deploy.generator import GeneratorConfig, generate_plan_with_fix_loop
    from bnbagent.deploy.linter import (
        LinterConfig, lint, reconcile_cdk_nag_findings, write_cdk_files,
    )
    src = _pack(fx)
    cfg = GeneratorConfig(region=REGION)

    def on_attempt(n, plan):
        adir = wd / f"attempt_{n}"
        if adir.exists():
            shutil.rmtree(adir)
        adir.mkdir(parents=True)
        for p, data in src.items():
            (adir / p).write_bytes(data)
        write_cdk_files(list(plan.cdk_files), adir)
        out = subprocess.run(["cdk", "synth", "--no-staging"], cwd=adir,
                             capture_output=True, text=True, timeout=600,
                             env={**os.environ, "PYTHONPATH": str(SDK)})
        tmpls = list((adir / "cdk.out").glob("*.template.json"))
        if not tmpls:
            tail = " | ".join(((out.stderr or out.stdout) or "").splitlines()[-2:])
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

    r = generate_plan_with_fix_loop(src, config=cfg, agent_name=fx.name,
                                    on_attempt=on_attempt, max_retries=2)
    if r.final_status not in ("passed_first_shot", "passed_after_fix"):
        return False, f"lint {r.final_status}"
    # materialise the winning attempt into a deployable dir
    win = wd / f"attempt_{r.passed_attempt}"
    deploy_dir = wd / "deploy"
    if deploy_dir.exists():
        shutil.rmtree(deploy_dir)
    shutil.copytree(win, deploy_dir, ignore=shutil.ignore_patterns("cdk.out"))
    shutil.copy2(SERVER_PY, deploy_dir / "server.py")
    (deploy_dir / "Dockerfile").write_text(_DEPLOY_DOCKER)
    reqs = deploy_dir / "requirements.txt"
    if not reqs.exists() or b"boto3" not in reqs.read_bytes():
        reqs.write_text("boto3\n")
    # cdk-nag is an EVAL-time gate, already passed (its IAM5 hits on the
    # AgentCore L2 wildcards are absorbed by linter.reconcile_cdk_nag_findings).
    # `cdk deploy` re-runs synth, and the injected AwsSolutionsChecks Aspect
    # would abort deploy on those same already-reconciled findings. Strip the
    # Aspect from the deploy copy so deploy tests CloudFormation acceptance,
    # not a second (un-reconciled) cdk-nag pass.
    app = deploy_dir / "app.py"
    if app.exists():
        lines = app.read_text().splitlines()
        # Drop ALL cdk-nag traces: the import, the AwsSolutionsChecks instance,
        # and EVERY Aspects.of(...).add(...) line. The Aspect is only ever
        # cdk-nag in these generated apps, and removing only the instance line
        # while keeping `Aspects.of(app).add(<var>)` left a dangling NameError
        # (the var, e.g. `Cdk_nag_checks`, doesn't contain "AwsSolutions").
        kept = [ln for ln in lines
                if "AwsSolutionsChecks" not in ln
                and "cdk_nag" not in ln
                and "NagSuppressions" not in ln
                and "Aspects.of" not in ln]
        app.write_text("\n".join(kept) + "\n")
    return True, f"lint pass (attempt {r.passed_attempt})"


def _deploy(deploy_dir: Path) -> tuple[bool, str, dict]:
    out = subprocess.run(
        ["cdk", "deploy", "--all", "--require-approval", "never",
         "--outputs-file", "outputs.json"],
        cwd=deploy_dir, capture_output=True, text=True, timeout=1800,
        env={**os.environ, "PYTHONPATH": str(SDK)},
    )
    ok = out.returncode == 0
    outputs = {}
    of = deploy_dir / "outputs.json"
    if of.exists():
        try:
            outputs = json.loads(of.read_text())
        except Exception:
            pass
    tail = " | ".join(((out.stderr or out.stdout) or "").splitlines()[-3:])[:400]
    return ok, tail, outputs


def _runtime_arn(outputs: dict) -> str | None:
    for stack, kv in outputs.items():
        for k, v in kv.items():
            if "RuntimeArn" in k or (isinstance(v, str) and ":runtime/" in v):
                return v
    return None


# The invoke probe exercises each agent's `process_task(job)` handler. Most
# fixtures treat `description` as free text, so a plain-text ping is a valid
# job. A few expect `description` to be a structured (JSON) payload of their
# own shape — sending them plain text makes their OWN handler raise (a fixture
# contract, not a generator defect). Per-fixture probes send each handler a job
# it actually accepts, so invoke measures "does the deployed runtime respond",
# not "does the universal ping happen to match this handler".
_DEFAULT_PROBE = {"description": "ping", "id": "phaseb"}
_PROBE_PAYLOADS: dict[str, dict] = {
    # t1-02 does json.loads(job["description"])[...] — description must itself
    # be a JSON object carrying positions + targets.
    "t1-02-portfolio-rebalancer": {
        "id": "phaseb",
        "description": json.dumps(
            {"positions": {"BTC": 0.6, "ETH": 0.4}, "targets": {"BTC": 0.5, "ETH": 0.5}}
        ),
    },
}


def _invoke(runtime_arn: str, fixture_name: str = "") -> tuple[bool, str]:
    import boto3
    payload = _PROBE_PAYLOADS.get(fixture_name, _DEFAULT_PROBE)
    try:
        c = boto3.client("bedrock-agentcore", region_name=REGION)
        resp = c.invoke_agent_runtime(
            agentRuntimeArn=runtime_arn,
            payload=json.dumps(payload).encode(),
        )
        code = resp.get("statusCode") or resp["ResponseMetadata"]["HTTPStatusCode"]
        return (200 <= int(code) < 300), f"status={code}"
    except Exception as e:  # noqa: BLE001
        return False, f"{type(e).__name__}: {e}"[:200]


def _destroy(deploy_dir: Path):
    subprocess.run(["cdk", "destroy", "--all", "--force"], cwd=deploy_dir,
                   capture_output=True, text=True, timeout=1800,
                   env={**os.environ, "PYTHONPATH": str(SDK)})


def main() -> int:
    if OUT.exists():
        shutil.rmtree(OUT)
    OUT.mkdir(parents=True)
    results = []
    for rel in SAMPLE:
        fx = FIXTURES / rel
        name = fx.name
        wd = OUT / name
        print(f"\n=== {name} ===")
        t0 = time.monotonic()
        gen_ok, gen_note = _gen_and_synth(fx, wd)
        print(f"  generate+lint: {gen_ok} ({gen_note})")
        rec = {"fixture": name, "lint_ok": gen_ok, "lint_note": gen_note,
               "deploy_ok": None, "invoke_ok": None}
        if not gen_ok:
            results.append(rec); continue
        dd = wd / "deploy"
        dep_ok, dep_note, outputs = _deploy(dd)
        rec["deploy_ok"] = dep_ok; rec["deploy_note"] = dep_note
        print(f"  deploy: {dep_ok} ({dep_note})")
        if dep_ok:
            arn = _runtime_arn(outputs)
            if arn:
                inv_ok, inv_note = _invoke(arn, name)
                rec["invoke_ok"] = inv_ok; rec["invoke_note"] = inv_note
                print(f"  invoke: {inv_ok} ({inv_note})")
            else:
                rec["invoke_note"] = "no runtime ARN in outputs"
        print(f"  destroying... (elapsed {time.monotonic()-t0:.0f}s)")
        _destroy(dd)
        results.append(rec)

    (OUT / "phase_b_results.json").write_text(json.dumps(results, indent=2))
    print("\n=== PHASE B DEPLOY RESULTS ===")
    lint_pass = sum(1 for r in results if r["lint_ok"])
    dep_pass = sum(1 for r in results if r.get("deploy_ok"))
    inv_pass = sum(1 for r in results if r.get("invoke_ok"))
    n = len(results)
    print(f"  lint pass:   {lint_pass}/{n}")
    print(f"  deploy pass: {dep_pass}/{n}")
    print(f"  invoke pass: {inv_pass}/{n}")
    for r in results:
        print(f"  {r['fixture']:<32} lint={r['lint_ok']} deploy={r.get('deploy_ok')} invoke={r.get('invoke_ok')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
