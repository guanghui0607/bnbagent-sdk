"""End-to-end best-practice evaluation across the tiered fixture matrix.

Implements the run plan from
``docs/01-design/15-deploy-eval-plan.md`` §2 and the artefact spec from §3:

  * Walks ``corpus/t0/``..``corpus/t5/`` (50 fixtures total when fully
    populated; gracefully skips empty tier directories so this driver works
    even while the matrix is being authored).
  * Per fixture, runs ``--seeds N`` independent generations through the
    bounded fix-loop from ``bnbagent.deploy.generator.generate_plan_with_fix_loop``
    (≤ 2 retries, regenerate-on-fail, lint findings fed back into the next
    prompt).
  * Per attempt, materialises ``cdk_files`` + agent sources to a temp build
    dir, runs ``cdk synth`` (treats failure as a synth_error finding), then
    runs ``bnbagent.deploy.linter.lint`` against the synthed CFN template.
  * Parallelism: ``ThreadPoolExecutor(max_workers=K)``; each (fixture, seed)
    pair is a single job that drives the fix loop sequentially.

Output artefacts under ``--out-dir``:

  - ``per_attempt.jsonl`` — one record per (fixture, seed, attempt)
  - ``per_seed.json``     — per-seed rollup
  - ``per_fixture.json``  — per-fixture rollup (spec §3.3)
  - ``per_tier.json``     — per-tier rollup
  - ``scorecard.md``      — markdown scorecard, grouped by tier
  - ``scorecard.csv``     — plot-ready CSV

The ``--mode offline`` path is preserved for sanity / regression runs without
Bedrock entitlement; it routes through the same fix loop using the offline
AST + template fallback in ``bnbagent.deploy.generator``.

Usage::

    uv run python bnbagent-sdk/evals/iac_generation/run_eval.py \\
        --mode bedrock \\
        --seeds 5 \\
        --workers 10 \\
        --out-dir docs/evidence/best-practice-2026-05-29/

    # Optional filters
    #   --only-tier t0,t1
    #   --max-retries 2
    #   --fixtures-dir bnbagent-sdk/evals/iac_generation/corpus/
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
SDK = REPO / "bnbagent-sdk"
FIXTURES = HERE / "corpus"

sys.path.insert(0, str(SDK))


# --------------------------------------------------------------------------- #
# Fixture discovery                                                           #
# --------------------------------------------------------------------------- #

_TIER_DIR_RE = re.compile(r"^t(\d+)$", re.IGNORECASE)


@dataclass(frozen=True)
class Fixture:
    """One agent fixture on disk.

    ``tier`` is upper-cased (``"T0"`` … ``"T5"``) to match the spec's tables.
    For legacy flat fixtures (e.g. ``corpus/01-minimal-summarizer``) we
    label the tier ``"legacy"`` so they're visible in the scorecard but not
    counted toward the tiered statistics.
    """

    name: str
    path: Path
    tier: str


def discover_fixtures(
    fixtures_dir: Path, *, only_tiers: set[str] | None = None
) -> list[Fixture]:
    """Walk ``fixtures_dir`` and return Fixture records.

    Recognised layouts:

      * ``corpus/t<N>/<fixture>/`` — current target layout. Every immediate
        subdirectory of ``t<N>/`` is a fixture.
      * ``corpus/<fixture>/``      — legacy flat layout. Treated as
        ``tier="legacy"`` and skipped when ``--only-tier`` is set.

    Empty tier directories are silently ignored — the matrix is being
    populated by parallel agents and we don't want a missing ``t5/`` to abort
    the whole run.
    """
    if not fixtures_dir.exists():
        return []

    fixtures: list[Fixture] = []
    for child in sorted(fixtures_dir.iterdir()):
        if not child.is_dir():
            continue
        m = _TIER_DIR_RE.match(child.name)
        if m:
            tier = f"T{m.group(1)}"
            if only_tiers and tier not in only_tiers:
                continue
            for sub in sorted(child.iterdir()):
                if sub.is_dir() and _looks_like_fixture(sub):
                    fixtures.append(Fixture(name=sub.name, path=sub, tier=tier))
            continue
        # Legacy flat directory.
        if only_tiers:
            continue
        if _looks_like_fixture(child):
            fixtures.append(Fixture(name=child.name, path=child, tier="legacy"))
    return fixtures


def _looks_like_fixture(p: Path) -> bool:
    """A fixture must contain at least one Python source file."""
    return any(f.suffix == ".py" for f in p.rglob("*") if f.is_file())


# --------------------------------------------------------------------------- #
# Materialise + synth + lint per attempt                                      #
# --------------------------------------------------------------------------- #


def _pack_sources(d: Path) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    for p in d.rglob("*"):
        if not p.is_file():
            continue
        if "__pycache__" in p.parts or p.suffix == ".pyc":
            continue
        out[p.relative_to(d).as_posix()] = p.read_bytes()
    return out


def _materialise(plan, dest: Path, *, agent_dir: Path) -> None:
    """Lay out the build dir as a real dev would: agent sources alongside the
    LLM-emitted CDK files. The CDK uses ``from_asset(".")`` to bake the agent
    image, so Dockerfile + ``agent.py`` + ``requirements.txt`` must sit beside
    ``app.py`` / ``cdk.json``.
    """
    from bnbagent.deploy.linter import write_cdk_files

    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    for p in agent_dir.rglob("*"):
        if not p.is_file():
            continue
        if "__pycache__" in p.parts or p.suffix == ".pyc":
            continue
        rel = p.relative_to(agent_dir)
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(p, target)
    write_cdk_files(list(plan.cdk_files), dest)


# cdk-nag prints annotations to stderr in the form
#   [Error at /Stack/Path/Resource] AwsSolutions-IAM5[Resource::*]: <message>
#   [Warning at /Stack/Path] AwsSolutions-XXX: <message>
_CDK_NAG_LINE_RE = re.compile(
    r"\[(?P<level>Error|Warning) at (?P<path>[^\]]+)\]\s+"
    r"(?P<rule>AwsSolutions-[A-Za-z0-9]+)"
    r"(?:\[[^\]]*\])?\s*:?\s*(?P<msg>.*)"
)


def _parse_cdk_nag_findings(synth_output: str) -> list[dict]:
    """Pull structured cdk-nag findings out of a synth log.

    cdk-nag runs as a synth-time Aspect (injected by the LLM-emitted app.py per
    the generator prompt). Its ``Error``-level annotations also cause ``cdk
    synth`` to exit non-zero, so this is called on synth failure to turn the
    log into feed-back-able findings rather than one opaque blurb. ``Error`` →
    HIGH, ``Warning`` → MEDIUM, matching the rule-pack severity policy.
    """
    findings: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for line in synth_output.splitlines():
        m = _CDK_NAG_LINE_RE.search(line)
        if not m:
            continue
        rule = m.group("rule")
        path = m.group("path").strip()
        key = (rule, path)
        if key in seen:
            continue
        seen.add(key)
        findings.append(
            {
                "severity": "HIGH" if m.group("level") == "Error" else "MEDIUM",
                "rule_id": f"cdk-nag.{rule}",
                "message": (m.group("msg").strip() or rule)[:400],
                "location": path,
            }
        )
    return findings


def _cdk_synth(app_dir: Path) -> tuple[Path | None, str, list[dict]]:
    """Run ``cdk synth``.

    Returns ``(template_path, blurb, cdk_nag_findings)``.

    cdk-nag runs as a synth-time Aspect; its ``Error`` annotations make
    ``cdk synth`` exit non-zero *after* the cloud assembly is already written.
    So a non-zero return code does NOT mean "no template" — the template is
    usually present and valid. We therefore key success on the template
    existing, not on the return code:

      * template written → return ``(template_path, blurb, cdk_nag_findings)``.
        ``cdk_nag_findings`` carries any parsed AwsSolutions annotations so the
        driver can reconcile them against the SDK whitelist; ``blurb`` is empty
        on a clean rc=0 synth.
      * no template (real failure: import error, API misuse, timeout) →
        ``(None, error_blurb, [])``.
    """
    try:
        out = subprocess.run(
            ["cdk", "synth", "--no-staging"],
            cwd=app_dir,
            capture_output=True,
            text=True,
            timeout=600,
            env={**os.environ, "PYTHONPATH": str(SDK)},
        )
    except subprocess.TimeoutExpired:
        return None, "cdk synth timed out after 600s", []
    except FileNotFoundError:
        return None, "cdk CLI not found on PATH", []

    combined = (out.stderr or "") + "\n" + (out.stdout or "")
    nag = _parse_cdk_nag_findings(combined)
    cloud_asm = app_dir / "cdk.out"
    tmpls = list(cloud_asm.glob("*.template.json"))
    if tmpls:
        # Template exists — succeed even if rc != 0 (cdk-nag aborted post-synth).
        blurb = "" if out.returncode == 0 else " | ".join(
            combined.strip().splitlines()[-4:]
        )[:600]
        return tmpls[0], blurb, nag
    # No template: genuine synth failure.
    tail = combined.strip().splitlines()
    blurb = " | ".join(tail[-4:])[:600] or f"rc={out.returncode}"
    return None, blurb, nag


def _lint_template(plan, template_path: Path) -> tuple[bool, list[dict]]:
    from bnbagent.deploy.linter import LinterConfig, lint

    cfn_template = json.loads(template_path.read_text())
    # Full gate per doc 12 §3.2 architecture: SDK agent invariants PLUS the
    # off-the-shelf scanners (checkov + cfn-nag). cdk-nag is the synth-time
    # Aspect handled in _cdk_synth; checkov/cfn-nag scan the synthesised
    # template here. run_external=True invokes whichever scanners are on PATH
    # (or, for cfn-nag, the pinned Docker image).
    result = lint(
        plan, cfn_template=cfn_template, config=LinterConfig(run_external=True)
    )
    return result.passed, [
        {
            "severity": f.severity,
            "rule_id": f.rule_id,
            "message": f.message,
            "location": f.location,
        }
        for f in result.findings
    ]


# --------------------------------------------------------------------------- #
# Driver — one (fixture, seed) job                                             #
# --------------------------------------------------------------------------- #


@dataclass
class AttemptRecord:
    """One per_attempt.jsonl line; mirrors spec §3.1."""

    fixture: str
    tier: str
    seed: int
    attempt: int
    duration_ms: int
    model_id: str
    prompt_version: str
    rule_pack_hash: str
    tokens_input: int | None
    tokens_output: int | None
    synth_ok: bool
    lint_passed: bool | None
    lint_findings: list[dict] = field(default_factory=list)
    error: str | None = None


@dataclass
class SeedRecord:
    """One per_seed.json entry; mirrors spec §3.2."""

    fixture: str
    tier: str
    seed: int
    attempts: int
    final_status: str
    passed_attempt: int | None
    first_findings: list[str]
    rule_pack_hash: str


def evaluate_seed(
    fixture: Fixture,
    seed: int,
    *,
    mode: str,
    workdir_root: Path,
    max_retries: int,
    region: str,
    model_id: str | None = None,
) -> tuple[list[AttemptRecord], SeedRecord]:
    """Run the fix-loop for one (fixture, seed) and return per-attempt + per-seed records."""
    from bnbagent.deploy.generator import (
        DEFAULT_MODEL_ID,
        DEFAULT_PROMPT_VERSION,
        GeneratorConfig,
        generate_plan_with_fix_loop,
    )

    if mode == "offline":
        os.environ["BNBAGENT_OFFLINE_GENERATOR"] = "1"
    else:
        os.environ.pop("BNBAGENT_OFFLINE_GENERATOR", None)
        os.environ.pop("BNBAGENT_OFFLINE_EXTRACTOR", None)

    sources = _pack_sources(fixture.path)
    cfg = GeneratorConfig(region=region, model_id=model_id or DEFAULT_MODEL_ID)

    attempt_records: list[AttemptRecord] = []
    synth_ok_per_attempt: dict[int, bool] = {}

    seed_workdir = workdir_root / fixture.name / f"seed_{seed}"
    seed_workdir.mkdir(parents=True, exist_ok=True)

    def on_attempt(attempt_no: int, plan) -> tuple[bool, list[dict]]:
        """Materialise + synth + lint; surface findings for the next regen.

        ``synth`` failures count as a lint failure with a synthetic finding
        ``synth_error.<reason>`` so the fix-loop's regenerate path still
        engages (rather than the loop seeing "no findings, no plan" and
        spinning).
        """
        attempt_dir = seed_workdir / f"attempt_{attempt_no}"
        try:
            _materialise(plan, attempt_dir, agent_dir=fixture.path)
        except Exception as e:  # noqa: BLE001 — record + treat as fail
            synth_ok_per_attempt[attempt_no] = False
            return False, [
                {
                    "severity": "HIGH",
                    "rule_id": "synth_error.materialise",
                    "message": f"failed to materialise cdk_files: {e}"[:400],
                    "location": None,
                }
            ]

        template_path, synth_err, cdk_nag_findings = _cdk_synth(attempt_dir)
        if template_path is None:
            # Genuine synth failure (import error, API misuse, timeout) — no
            # template was produced, so there's nothing to lint. Feed the blurb
            # back so the LLM fixes the code.
            synth_ok_per_attempt[attempt_no] = False
            return False, [
                {
                    "severity": "HIGH",
                    "rule_id": "synth_error.cdk_synth",
                    "message": synth_err[:400] or "cdk synth failed",
                    "location": None,
                }
            ]

        synth_ok_per_attempt[attempt_no] = True

        # Reconcile cdk-nag findings against the SDK wildcard whitelist: AWS-
        # required wildcards (xray/ecr/logs/agentcore-token/PutMetricData) the
        # AgentCore L2 construct emits are absorbed; LLM-authored wildcards stay.
        from bnbagent.deploy.linter import reconcile_cdk_nag_findings

        cfn_template = json.loads(template_path.read_text())
        reconciled_nag = reconcile_cdk_nag_findings(cdk_nag_findings, cfn_template)

        # Full gate: SDK invariants + checkov + cfn-nag (via _lint_template) ⋃
        # the reconciled cdk-nag findings. Pass iff nothing blocking remains.
        lint_passed, lint_findings = _lint_template(plan, template_path)
        all_findings = lint_findings + reconciled_nag
        blocking = [
            f for f in all_findings if f.get("severity") in ("HIGH", "MEDIUM")
        ]
        return (not blocking), all_findings

    try:
        loop_result = generate_plan_with_fix_loop(
            sources,
            config=cfg,
            agent_name=fixture.name,
            on_attempt=on_attempt,
            max_retries=max_retries,
        )
    except Exception as e:  # noqa: BLE001 — never crash the worker
        # Defensive: the fix-loop catches GeneratorError internally, but we
        # belt-and-brace so a bug there doesn't kill the whole job pool.
        synth_ok_per_attempt.setdefault(1, False)
        attempt_records.append(
            AttemptRecord(
                fixture=fixture.name,
                tier=fixture.tier,
                seed=seed,
                attempt=1,
                duration_ms=0,
                model_id=cfg.model_id,
                prompt_version=DEFAULT_PROMPT_VERSION,
                rule_pack_hash="",
                tokens_input=None,
                tokens_output=None,
                synth_ok=False,
                lint_passed=None,
                lint_findings=[],
                error=f"driver:{type(e).__name__}: {e}"[:200],
            )
        )
        seed_record = SeedRecord(
            fixture=fixture.name,
            tier=fixture.tier,
            seed=seed,
            attempts=1,
            final_status="errored",
            passed_attempt=None,
            first_findings=[],
            rule_pack_hash="",
        )
        return attempt_records, seed_record

    for a in loop_result.attempts:
        attempt_records.append(
            AttemptRecord(
                fixture=fixture.name,
                tier=fixture.tier,
                seed=seed,
                attempt=a.attempt,
                duration_ms=a.duration_ms,
                model_id=cfg.model_id,
                prompt_version=DEFAULT_PROMPT_VERSION,
                rule_pack_hash=loop_result.rule_pack_hash,
                tokens_input=a.tokens_input,
                tokens_output=a.tokens_output,
                synth_ok=synth_ok_per_attempt.get(a.attempt, False),
                lint_passed=a.lint_passed,
                lint_findings=list(a.lint_findings),
                error=a.error,
            )
        )

    first_findings = (
        [f["rule_id"] for f in loop_result.attempts[0].lint_findings]
        if loop_result.attempts
        else []
    )

    seed_record = SeedRecord(
        fixture=fixture.name,
        tier=fixture.tier,
        seed=seed,
        attempts=len(loop_result.attempts),
        final_status=loop_result.final_status,
        passed_attempt=loop_result.passed_attempt,
        first_findings=first_findings,
        rule_pack_hash=loop_result.rule_pack_hash,
    )
    return attempt_records, seed_record


# --------------------------------------------------------------------------- #
# Rollups (spec §3.3 / §3.4)                                                  #
# --------------------------------------------------------------------------- #


def _service_count(fixture: Fixture) -> int:
    """Best-effort service count for a fixture.

    We don't keep the GeneratedPlan around in the seed record, so we approximate
    by reading the agent's optional ``agent.json`` if present (which mirrors
    the LLM-side requirements list). When unavailable we fall back to ``0``;
    the rollup CSV just has a missing value rather than a fake one.
    """
    decl = fixture.path / "agent.json"
    if decl.exists():
        try:
            obj = json.loads(decl.read_text())
        except json.JSONDecodeError:
            return 0
        needs = obj.get("needs") if isinstance(obj, dict) else None
        if isinstance(needs, dict):
            return len(needs)
    return 0


def rollup_per_fixture(
    fixture: Fixture,
    seed_records: list[SeedRecord],
    attempt_records: list[AttemptRecord],
) -> dict:
    """Per-fixture rollup matching spec §3.3."""
    n = len(seed_records)
    if n == 0:
        return {
            "fixture": fixture.name,
            "tier": fixture.tier,
            "service_count": _service_count(fixture),
            "seeds": 0,
            "first_shot_pass_rate": None,
            "two_shot_pass_rate": None,
            "three_shot_pass_rate": None,
            "saturated_rate": None,
            "errored_rate": None,
            "mean_attempts_to_pass": None,
            "top_findings": [],
        }

    first_shot = sum(1 for s in seed_records if s.final_status == "passed_first_shot")
    passed_by_2 = sum(
        1
        for s in seed_records
        if s.final_status in ("passed_first_shot", "passed_after_fix")
        and (s.passed_attempt or 99) <= 2
    )
    passed_by_3 = sum(
        1
        for s in seed_records
        if s.final_status in ("passed_first_shot", "passed_after_fix")
        and (s.passed_attempt or 99) <= 3
    )
    saturated = sum(1 for s in seed_records if s.final_status == "saturated")
    errored = sum(1 for s in seed_records if s.final_status == "errored")

    attempts_to_pass = [
        s.passed_attempt for s in seed_records if s.passed_attempt is not None
    ]
    mean_atp = (
        round(statistics.fmean(attempts_to_pass), 3) if attempts_to_pass else None
    )

    finding_counter: Counter[str] = Counter()
    for ar in attempt_records:
        if ar.lint_passed is False:
            for f in ar.lint_findings:
                finding_counter[f.get("rule_id", "unknown")] += 1
    top = [
        {"rule_id": rid, "count": c}
        for rid, c in finding_counter.most_common(10)
    ]

    return {
        "fixture": fixture.name,
        "tier": fixture.tier,
        "service_count": _service_count(fixture),
        "seeds": n,
        "first_shot_pass_rate": round(first_shot / n, 3),
        "two_shot_pass_rate": round(passed_by_2 / n, 3),
        "three_shot_pass_rate": round(passed_by_3 / n, 3),
        "saturated_rate": round(saturated / n, 3),
        "errored_rate": round(errored / n, 3),
        "mean_attempts_to_pass": mean_atp,
        "top_findings": top,
    }


def rollup_per_tier(per_fixture: list[dict]) -> list[dict]:
    """Tier-level rollup: averages across fixtures within a tier."""
    by_tier: dict[str, list[dict]] = defaultdict(list)
    for r in per_fixture:
        by_tier[r["tier"]].append(r)

    out: list[dict] = []
    for tier in sorted(by_tier):
        rows = by_tier[tier]
        # Pool seeds across fixtures in the tier for the headline rates.
        n_seeds = sum(r.get("seeds", 0) for r in rows)
        if n_seeds == 0:
            out.append(
                {
                    "tier": tier,
                    "fixtures": len(rows),
                    "seeds": 0,
                    "first_shot_pass_rate": None,
                    "two_shot_pass_rate": None,
                    "three_shot_pass_rate": None,
                    "saturated_rate": None,
                    "mean_attempts_to_pass": None,
                }
            )
            continue
        first = sum((r.get("first_shot_pass_rate") or 0) * r["seeds"] for r in rows)
        two = sum((r.get("two_shot_pass_rate") or 0) * r["seeds"] for r in rows)
        three = sum((r.get("three_shot_pass_rate") or 0) * r["seeds"] for r in rows)
        sat = sum((r.get("saturated_rate") or 0) * r["seeds"] for r in rows)
        err = sum((r.get("errored_rate") or 0) * r["seeds"] for r in rows)
        atp_values = [
            r["mean_attempts_to_pass"]
            for r in rows
            if r.get("mean_attempts_to_pass") is not None
        ]
        out.append(
            {
                "tier": tier,
                "fixtures": len(rows),
                "seeds": n_seeds,
                "first_shot_pass_rate": round(first / n_seeds, 3),
                "two_shot_pass_rate": round(two / n_seeds, 3),
                "three_shot_pass_rate": round(three / n_seeds, 3),
                "saturated_rate": round(sat / n_seeds, 3),
                "errored_rate": round(err / n_seeds, 3),
                "mean_attempts_to_pass": (
                    round(statistics.fmean(atp_values), 3) if atp_values else None
                ),
            }
        )
    return out


# --------------------------------------------------------------------------- #
# Scorecard rendering                                                          #
# --------------------------------------------------------------------------- #


def render_scorecard_md(
    per_fixture: list[dict], per_tier: list[dict], *, mode: str
) -> str:
    lines: list[str] = []
    lines.append("# Best-practice scorecard")
    lines.append("")
    lines.append(f"_mode: **{mode}**_")
    lines.append("")
    lines.append("## Per-tier summary")
    lines.append("")
    lines.append(
        "| Tier | Fixtures | Seeds | 1-shot | 2-shot | 3-shot | Saturated | Mean attempts |"
    )
    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|")
    for t in per_tier:
        lines.append(
            "| {tier} | {fix} | {seeds} | {one} | {two} | {three} | {sat} | {atp} |".format(
                tier=t["tier"],
                fix=t["fixtures"],
                seeds=t["seeds"],
                one=_fmt_pct(t.get("first_shot_pass_rate")),
                two=_fmt_pct(t.get("two_shot_pass_rate")),
                three=_fmt_pct(t.get("three_shot_pass_rate")),
                sat=_fmt_pct(t.get("saturated_rate")),
                atp=_fmt_num(t.get("mean_attempts_to_pass")),
            )
        )
    lines.append("")
    lines.append("## Per-fixture detail")
    lines.append("")

    by_tier: dict[str, list[dict]] = defaultdict(list)
    for r in per_fixture:
        by_tier[r["tier"]].append(r)

    for tier in sorted(by_tier):
        lines.append(f"### {tier}")
        lines.append("")
        lines.append(
            "| Fixture | Services | Seeds | 1-shot | 2-shot | 3-shot | Saturated | Mean attempts | Top finding |"
        )
        lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---|")
        for r in sorted(by_tier[tier], key=lambda x: x["fixture"]):
            top = r.get("top_findings") or []
            top_label = "—" if not top else f"{top[0]['rule_id']} ({top[0]['count']})"
            lines.append(
                "| {fix} | {sc} | {seeds} | {one} | {two} | {three} | {sat} | {atp} | {top} |".format(
                    fix=r["fixture"],
                    sc=r.get("service_count") or "—",
                    seeds=r["seeds"],
                    one=_fmt_pct(r.get("first_shot_pass_rate")),
                    two=_fmt_pct(r.get("two_shot_pass_rate")),
                    three=_fmt_pct(r.get("three_shot_pass_rate")),
                    sat=_fmt_pct(r.get("saturated_rate")),
                    atp=_fmt_num(r.get("mean_attempts_to_pass")),
                    top=top_label,
                )
            )
        lines.append("")
    return "\n".join(lines) + "\n"


def render_scorecard_csv(per_fixture: list[dict]) -> str:
    """Plot-ready CSV — one row per fixture, columns per spec §3.4."""
    buf: list[str] = []
    writer = csv.writer(_StringWriter(buf))
    writer.writerow(
        [
            "fixture",
            "tier",
            "service_count",
            "first_shot",
            "two_shot",
            "three_shot",
            "saturated",
            "mean_attempts",
        ]
    )
    for r in sorted(per_fixture, key=lambda x: (x["tier"], x["fixture"])):
        writer.writerow(
            [
                r["fixture"],
                r["tier"],
                r.get("service_count") or "",
                _csv_num(r.get("first_shot_pass_rate")),
                _csv_num(r.get("two_shot_pass_rate")),
                _csv_num(r.get("three_shot_pass_rate")),
                _csv_num(r.get("saturated_rate")),
                _csv_num(r.get("mean_attempts_to_pass")),
            ]
        )
    return "".join(buf)


class _StringWriter:
    """csv.writer expects a .write() target; gather lines into a list."""

    def __init__(self, buf: list[str]) -> None:
        self._buf = buf

    def write(self, s: str) -> int:
        self._buf.append(s)
        return len(s)


def _fmt_pct(v) -> str:
    if v is None:
        return "—"
    return f"{v * 100:.0f}%"


def _fmt_num(v) -> str:
    if v is None:
        return "—"
    return f"{v:.2f}"


def _csv_num(v) -> str:
    if v is None:
        return ""
    return f"{v:.3f}" if isinstance(v, float) else str(v)


# --------------------------------------------------------------------------- #
# Entry point                                                                  #
# --------------------------------------------------------------------------- #


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--mode",
        choices=("bedrock", "offline"),
        default="bedrock",
        help="Generator backend: bedrock (default, needs AWS creds) or offline (AST + template).",
    )
    parser.add_argument(
        "--seeds",
        type=int,
        default=5,
        help="Independent generations per fixture (default: 5).",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=10,
        help="Worker threads (default: 10).",
    )
    parser.add_argument(
        "--max-retries",
        type=int,
        default=2,
        help="Fix-loop retries per seed (default: 2; total attempts = retries+1).",
    )
    parser.add_argument(
        "--region",
        default="us-east-1",
        help="AWS region for Bedrock (default: us-east-1, where Haiku 4.5 inference profile lives).",
    )
    parser.add_argument(
        "--model-id",
        default=None,
        help="Bedrock model/inference-profile id for the generator. Defaults to "
        "the SDK's pinned Haiku 4.5. Set to e.g. us.anthropic.claude-sonnet-4-6 "
        "or us.anthropic.claude-opus-4-8 for the hybrid-model ablation.",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="Output directory. Defaults to a fresh tmp dir; set this to "
        "docs/evidence/best-practice-<UTC-date>/ to regenerate committed evidence.",
    )
    parser.add_argument(
        "--fixtures-dir",
        type=Path,
        default=FIXTURES,
        help="Directory of agent fixtures (default: evals/iac_generation/fixtures).",
    )
    parser.add_argument(
        "--only-tier",
        default=None,
        help="Comma-separated tier filter, e.g. 't0,t1'. Default: all tiers.",
    )
    parser.add_argument(
        "--keep-workdir",
        action="store_true",
        help="Keep the per-attempt build dirs after the run (useful for debugging).",
    )
    args = parser.parse_args()

    out_root = args.out_dir or Path(tempfile.mkdtemp(prefix="bnbagent-bp-"))
    out_root.mkdir(parents=True, exist_ok=True)

    only_tiers: set[str] | None = None
    if args.only_tier:
        only_tiers = {t.strip().upper() for t in args.only_tier.split(",") if t.strip()}

    fixtures = discover_fixtures(args.fixtures_dir, only_tiers=only_tiers)
    if not fixtures:
        print(
            f"No fixtures found under {args.fixtures_dir} (filter={only_tiers}).",
            file=sys.stderr,
        )
        return 2

    print(
        f"Discovered {len(fixtures)} fixtures across "
        f"{sorted({f.tier for f in fixtures})}; "
        f"running {args.seeds} seeds × {len(fixtures)} = "
        f"{args.seeds * len(fixtures)} jobs, workers={args.workers}, mode={args.mode}"
    )

    # Scanner availability pre-flight. The linter SILENTLY skips an
    # off-the-shelf scanner whose binary/Docker image isn't reachable
    # (returns []), so a run can quietly degrade from the documented
    # 4-scanner gate to fewer — and the numbers still look fine. Surface
    # exactly which scanners will participate so the result is honest.
    import shutil as _shutil
    from bnbagent.deploy.linter import _cfn_nag_command  # type: ignore

    checkov_ok = _shutil.which("checkov") is not None
    cfn_nag_ok = _cfn_nag_command(Path("/tmp/_probe.json")) is not None
    scanners = ["cdk-nag (synth Aspect)", "agent-invariants"]
    if checkov_ok:
        scanners.append("checkov")
    if cfn_nag_ok:
        scanners.append("cfn-nag")
    print(f"  scanners active: {', '.join(scanners)}")
    missing = [
        n for n, ok in (("checkov", checkov_ok), ("cfn-nag", cfn_nag_ok)) if not ok
    ]
    if missing:
        print(
            f"  ⚠️  WARNING: {', '.join(missing)} NOT available — this run is a "
            f"DEGRADED gate, not the full 4-scanner gate. "
            f"(cfn-nag needs cfn_nag_scan on PATH or Docker running.) "
            f"Findings/pass-rate will be optimistic; fix before publishing evidence.",
            file=sys.stderr,
        )

    workdir_root = out_root / "_workdirs"
    workdir_root.mkdir(parents=True, exist_ok=True)

    # ----------------------------------------------------------------------- #
    # Schedule (fixture, seed) jobs                                           #
    # ----------------------------------------------------------------------- #
    attempt_records: list[AttemptRecord] = []
    seed_records: list[SeedRecord] = []
    write_lock = threading.Lock()
    completed = 0
    total_jobs = len(fixtures) * args.seeds
    t_start = time.monotonic()

    def submit(fixture: Fixture, seed: int):
        return evaluate_seed(
            fixture,
            seed,
            mode=args.mode,
            workdir_root=workdir_root,
            max_retries=args.max_retries,
            region=args.region,
            model_id=args.model_id,
        )

    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        futures = {
            pool.submit(submit, f, s): (f, s)
            for f in fixtures
            for s in range(args.seeds)
        }
        for fut in as_completed(futures):
            f, s = futures[fut]
            try:
                ar_list, sr = fut.result()
            except Exception as e:  # noqa: BLE001 — log + continue
                tb = traceback.format_exc(limit=2).replace("\n", " | ")
                with write_lock:
                    print(
                        f"[ERR] {f.tier} {f.name} seed={s}: {type(e).__name__}: {e} :: {tb[:400]}",
                        file=sys.stderr,
                    )
                    completed += 1
                continue
            with write_lock:
                attempt_records.extend(ar_list)
                seed_records.append(sr)
                completed += 1
                elapsed = time.monotonic() - t_start
                print(
                    f"[{completed:>3}/{total_jobs}] {f.tier} {f.name} seed={s} "
                    f"-> {sr.final_status} (attempts={sr.attempts}, t+{elapsed:.0f}s)"
                )

    # ----------------------------------------------------------------------- #
    # Write artefacts                                                          #
    # ----------------------------------------------------------------------- #
    per_attempt_path = out_root / "per_attempt.jsonl"
    with per_attempt_path.open("w") as fh:
        for ar in sorted(
            attempt_records, key=lambda x: (x.tier, x.fixture, x.seed, x.attempt)
        ):
            fh.write(json.dumps(asdict(ar)) + "\n")

    per_seed_path = out_root / "per_seed.json"
    per_seed_path.write_text(
        json.dumps(
            [asdict(s) for s in sorted(seed_records, key=lambda x: (x.tier, x.fixture, x.seed))],
            indent=2,
        )
    )

    per_fixture: list[dict] = []
    by_fixture_seeds: dict[tuple[str, str], list[SeedRecord]] = defaultdict(list)
    by_fixture_attempts: dict[tuple[str, str], list[AttemptRecord]] = defaultdict(list)
    for s in seed_records:
        by_fixture_seeds[(s.tier, s.fixture)].append(s)
    for ar in attempt_records:
        by_fixture_attempts[(ar.tier, ar.fixture)].append(ar)
    fixture_by_key = {(f.tier, f.name): f for f in fixtures}
    for key in sorted(by_fixture_seeds):
        fx = fixture_by_key.get(key)
        if fx is None:
            continue
        per_fixture.append(
            rollup_per_fixture(
                fx,
                by_fixture_seeds[key],
                by_fixture_attempts.get(key, []),
            )
        )

    (out_root / "per_fixture.json").write_text(json.dumps(per_fixture, indent=2))

    per_tier = rollup_per_tier(per_fixture)
    (out_root / "per_tier.json").write_text(json.dumps(per_tier, indent=2))

    (out_root / "scorecard.md").write_text(
        render_scorecard_md(per_fixture, per_tier, mode=args.mode)
    )
    (out_root / "scorecard.csv").write_text(render_scorecard_csv(per_fixture))

    if not args.keep_workdir:
        shutil.rmtree(workdir_root, ignore_errors=True)

    elapsed = time.monotonic() - t_start
    print(
        f"\nDone in {elapsed:.0f}s. Artefacts under {out_root}:\n"
        f"  - per_attempt.jsonl ({len(attempt_records)} rows)\n"
        f"  - per_seed.json ({len(seed_records)} entries)\n"
        f"  - per_fixture.json ({len(per_fixture)} entries)\n"
        f"  - per_tier.json ({len(per_tier)} entries)\n"
        f"  - scorecard.md / scorecard.csv"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
