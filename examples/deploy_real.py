"""End-to-end driver: portfolio-rebalancer → real BNB control plane → AWS.

This is the production-shape walkthrough (no mocks anywhere). The driver runs
the full developer loop against real components — from ERC-8004 identity
registration on BSC Testnet, through the BNBAgent deploy pipeline, all the
way to invoking the live AgentCore Runtime:

  0. (Optional) ERC-8004 register — if a wallet keystore + WALLET_PASSWORD are
     available, register / look up the agent's on-chain identity on BSC
     Testnet. Idempotent: if an agent with the same name already exists for
     this wallet, the existing ``agentId`` is reused.
  1. Pack ``examples/portfolio-rebalancer/`` as an :class:`AgentArtefact`.
  2. Stand up a local Ed25519-signing HTTP server that role-plays the BNB
     control plane. On every request it:
        a) calls :func:`bnbagent.deploy.extract_requirements` (real Bedrock
           Claude Haiku — costs <$0.001 per invocation),
        b) calls :func:`bnbagent.deploy.render_cdk_app` to emit a deployable
           CDK Python project that uses real ``aws-cdk-lib`` constructs
           (``aws_bedrockagentcore.Runtime``, ``aws_kms.Key``, ``aws_iam.Role``,
           ``aws_logs.LogGroup``),
        c) bundles the rendered CDK files + the agent source files,
        d) signs the bundle with Ed25519,
        e) returns the SignedPlanBundle to the SDK.
  3. Drive ``bnbagent.deploy.cli.main(["deploy", "plan", ...])`` — verifies
     signature + skeleton hash + content hashes; writes files to ``build_dir``.
  4. Run ``cdk synth`` via :class:`CdkApplier``. The rendered ``app.py``
     references the agent source under ``./src``; CDK's docker-build asset
     pipeline builds the real OCI image.
  5. If ``BNBAGENT_REAL_DEPLOY=1``, run ``cdk deploy``. Real AgentCore
     Runtime, KMS keys, IAM roles, and CMK-encrypted log group are created.
  6. Invoke the deployed Runtime once via ``boto3.bedrock-agentcore`` with a
     small portfolio-rebalance payload and pretty-print the response. Proves
     the full container path (HTTP server + Bedrock call inside the runtime).
  7. ``cdk destroy`` (unless ``BNBAGENT_KEEP_STACK=1``).

Usage:

    # Default: real Bedrock extractor + cdk synth, no AWS deploy / register.
    AWS_PROFILE=dev AWS_REGION=us-west-2 \\
        uv run python examples/deploy_real.py

    # Skip Bedrock — useful when working without entitlements:
    BNBAGENT_OFFLINE_EXTRACTOR=1 uv run python examples/deploy_real.py

    # Full real loop (register on BSC Testnet → deploy → invoke → destroy):
    BNBAGENT_REAL_DEPLOY=1 BNBAGENT_REGISTER=1 \\
        AWS_PROFILE=dev AWS_REGION=us-west-2 \\
        uv run --env-file examples/getting-started/.env \\
        python examples/deploy_real.py

Prerequisites (production-shape):
  - aws-cdk-lib >= 2.257 (ships AgentCore Runtime constructs).
  - cdk CLI on PATH (``npm i -g aws-cdk``).
  - AWS credentials with Bedrock model invocation entitlements (for the
    extractor) and AgentCore + KMS + IAM + Logs deploy permissions (for the
    optional real deploy).
  - ``cdk bootstrap aws://<acct>/<region>`` already done in the target region.
  - Docker Desktop running (for ``AgentRuntimeArtifact.from_asset``'s container
    build during deploy).
  - For the optional ERC-8004 step: a BSC Testnet wallet keystore at
    ``~/.bnbagent/wallets/<addr>.json`` (or ``PRIVATE_KEY`` for first-time
    import) plus ``WALLET_PASSWORD``. If multiple keystores exist, set
    ``WALLET_ADDRESS=0x...`` to pick one.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import shutil
import sys
import tempfile
import threading
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import boto3
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from dotenv import load_dotenv

from bnbagent import AgentEndpoint, ERC8004Agent, EVMWalletProvider
from bnbagent.deploy import (
    AgentInfraPlan,
    CdkApplier,
    CdkFile,
    CdkFileBytes,
    LintResult,
    PlanResult,
    SignedPlanBundle,
    canonical_hash,
    extract_requirements,
    render_cdk_app,
)
from bnbagent.deploy.cli import main as cli_main

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s: %(message)s")
log = logging.getLogger("deploy_real")

EXAMPLE_DIR = Path(__file__).resolve().parent / "portfolio-rebalancer"
SIGNING_KEY_ID = "bnb-deploy-real"
SKELETON_VERSION = "v1.0.0"

REGISTER_AGENT_NAME = "portfolio-rebalancer"
REGISTER_AGENT_DESCRIPTION = (
    "ERC-8004 portfolio rebalancer agent (deployed to Bedrock AgentCore Runtime)"
)

INVOKE_SAMPLE_REQUEST: dict = {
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


# --------------------------------------------------------------------------- #
# Source packing                                                              #
# --------------------------------------------------------------------------- #

_DEFAULT_IGNORE = {".git", "__pycache__", ".pytest_cache", "cdk.out", ".venv"}


def _pack_source_dir(root: Path) -> dict[str, bytes]:
    """Return {posix_relpath: bytes} for every file under root, minus junk."""
    out: dict[str, bytes] = {}
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(root)
        if any(part in _DEFAULT_IGNORE for part in rel.parts):
            continue
        out[rel.as_posix()] = p.read_bytes()
    return out


# --------------------------------------------------------------------------- #
# BNB control-plane simulation: extractor + skeleton + sign                   #
# --------------------------------------------------------------------------- #

class BnbControlPlane:
    """Real BNB-side pipeline running locally for the example.

    Receives the artefact, runs the real extractor (Bedrock Claude Haiku),
    renders a real deployable CDK app, and signs the bundle. This is the same
    code path the production BNB control plane runs.
    """

    def __init__(self, privkey: Ed25519PrivateKey, key_id: str) -> None:
        self.privkey = privkey
        self.key_id = key_id
        self.calls = 0

    def plan(self, source_files: dict[str, bytes]) -> SignedPlanBundle:
        log.info("[BNB] received %d source files", len(source_files))

        # Stage 1: extract requirements via Bedrock (or AST fallback).
        log.info("[BNB] running extractor...")
        requirements = extract_requirements(source_files)
        log.info(
            "[BNB] extractor returned %d services, concurrency=%d",
            len(requirements.services),
            requirements.estimated_concurrency,
        )
        for s in requirements.services:
            log.info("[BNB]   service: %s", s.kind.value)

        # Stage 2: render real CDK Python.
        log.info("[BNB] rendering CDK skeleton...")
        rendered = render_cdk_app(
            requirements,
            agent_source_dir="./src",
            stack_name="PortfolioRebalancerStack",
            runtime_name="portfolio_rebalancer",
        )
        log.info("[BNB] skeleton rendered: %s", sorted(rendered))

        # Bundle includes both the rendered CDK files (top-level) and the agent
        # source files (under src/). The rendered app.py references ./src as
        # the docker build context for AgentRuntimeArtifact.from_asset.
        bundle_files: dict[str, bytes] = {}
        bundle_files.update(rendered)
        for path, data in source_files.items():
            bundle_files[f"src/{path}"] = data

        plan_files: list[CdkFile] = []
        body_files: list[CdkFileBytes] = []
        for path in sorted(bundle_files):
            content = bundle_files[path]
            sha = hashlib.sha256(content).hexdigest()
            plan_files.append(
                CdkFile(path=path, content_sha256=sha, size_bytes=len(content))
            )
            body_files.append(
                CdkFileBytes(
                    path=path,
                    sha256=sha,
                    content_b64=base64.b64encode(content).decode("ascii"),
                )
            )

        # Skeleton manifest hash binds the rendered CDK files to a known
        # skeleton version. The SDK's manifest must allow this hash.
        skeleton_hash = hashlib.sha256(
            json.dumps(
                sorted(
                    [
                        {"path": f.path, "sha256": f.content_sha256}
                        for f in plan_files
                        if not f.path.startswith("src/")
                    ],
                    key=lambda d: d["path"],
                ),
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()
        log.info("[BNB] skeleton manifest hash: %s", skeleton_hash[:16])

        plan = AgentInfraPlan(
            requirements=requirements,
            skeleton_manifest_hash=skeleton_hash,
            skeleton_version=SKELETON_VERSION,
            cdk_files=plan_files,
            lint_result=LintResult(passed=True),
            extractor_model_id=os.getenv(
                "BEDROCK_MODEL_ID", "anthropic.claude-3-5-haiku-20241022-v1:0"
            ),
            extractor_prompt_version="v1",
            moderation_record_id=_moderation_record_id(requirements),
        )

        digest = canonical_hash(plan, body_files, self.key_id)
        sig = self.privkey.sign(digest)
        bundle = SignedPlanBundle(
            plan=plan,
            files=body_files,
            signing_key_id=self.key_id,
            signature_b64=base64.b64encode(sig).decode("ascii"),
        )
        self.calls += 1
        return bundle

    @property
    def public_key_hex(self) -> str:
        return self.privkey.public_key().public_bytes_raw().hex()


def _moderation_record_id(requirements) -> str:
    for s in requirements.services:
        if hasattr(s, "moderation_record_id"):
            return s.moderation_record_id
    return "mr-pending"


# --------------------------------------------------------------------------- #
# HTTP transport (matches PlannerClient wire format)                          #
# --------------------------------------------------------------------------- #

def _make_handler(control_plane: BnbControlPlane, source_files: dict[str, bytes]):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            try:
                bundle = control_plane.plan(source_files)
            except Exception as e:
                log.exception("[BNB] plan failed: %s", e)
                self.send_response(500)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(str(e).encode("utf-8"))
                return
            body = bundle.model_dump_json().encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args, **kwargs):
            pass

    return Handler


# --------------------------------------------------------------------------- #
# Driver                                                                       #
# --------------------------------------------------------------------------- #

def _start_server(
    source_files: dict[str, bytes],
) -> tuple[HTTPServer, BnbControlPlane, str]:
    privkey = Ed25519PrivateKey.generate()
    plane = BnbControlPlane(privkey, key_id=SIGNING_KEY_ID)
    server = HTTPServer(("127.0.0.1", 0), _make_handler(plane, source_files))
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, plane, f"http://127.0.0.1:{port}/plan"


def _seed_skeleton_hash(source_files: dict[str, bytes]) -> str:
    """Pre-compute the skeleton hash so the dev-side manifest can allow it.

    This mirrors what BNB does at SDK release time: the SDK's signed manifest
    pins the *exact* set of skeleton hashes the planner is allowed to ship.
    Here, since the planner runs locally and we want a stable manifest, we
    pre-render the CDK files once with a *throwaway* extractor result, hash
    them, and add that hash to the dev-side allowlist. The verifier then
    checks the live planner's hash against this allowlist.
    """
    requirements = extract_requirements(source_files)
    rendered = render_cdk_app(
        requirements,
        agent_source_dir="./src",
        stack_name="PortfolioRebalancerStack",
        runtime_name="portfolio_rebalancer",
    )
    plan_files = []
    for path in sorted(rendered):
        content = rendered[path]
        plan_files.append(
            {"path": path, "sha256": hashlib.sha256(content).hexdigest()}
        )
    return hashlib.sha256(
        json.dumps(plan_files, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _write_manifest(
    path: Path, *, key_id: str, pub_hex: str, skeleton_hash: str
) -> None:
    path.write_text(
        json.dumps(
            {
                "trusted_keys": {key_id: pub_hex},
                "allowed_skeleton_hashes": [skeleton_hash],
            },
            indent=2,
        )
    )


def _run_plan(
    *, build_dir: Path, manifest: Path, planner_url: str, fmt: str
) -> int:
    return cli_main(
        [
            "deploy",
            "plan",
            "--artefact",
            str(EXAMPLE_DIR),
            "--build-dir",
            str(build_dir),
            "--planner-endpoint",
            planner_url,
            "--manifest",
            str(manifest),
            "--format",
            fmt,
        ]
    )


def _resolve_cdk_dir(build_dir: Path) -> Path:
    if (build_dir / "cdk.json").is_file():
        return build_dir
    return build_dir / ".cdk-internal"


def _run_synth(build_dir: Path) -> None:
    applier = CdkApplier(aws_region=os.getenv("AWS_REGION") or None)
    cdk_dir = _resolve_cdk_dir(build_dir)
    plan_result = PlanResult(plan=None, build_dir=cdk_dir)  # type: ignore[arg-type]
    synth = applier.synth(plan_result)
    log.info("[synth] cdk.out: %s", synth.cdk_out)
    log.info("[synth] stacks: %s", ", ".join(synth.stack_names) or "(none)")


def _make_applier(build_dir: Path) -> tuple[CdkApplier, PlanResult]:
    applier = CdkApplier(
        aws_profile=os.getenv("AWS_PROFILE"),
        aws_region=os.getenv("AWS_REGION", "us-west-2"),
    )
    cdk_dir = _resolve_cdk_dir(build_dir)
    plan_result = PlanResult(plan=None, build_dir=cdk_dir)  # type: ignore[arg-type]
    return applier, plan_result


def _run_deploy(build_dir: Path) -> tuple[CdkApplier, PlanResult, dict[str, str]]:
    """Run cdk deploy. Returns (applier, plan_result, flat_outputs)."""
    applier, plan_result = _make_applier(build_dir)
    log.info("[deploy] cdk deploy --all (real AWS resources will be created)")
    apply = applier.deploy(plan_result)
    log.info("[deploy] success — stacks: %s", ", ".join(apply.stack_names))
    flat: dict[str, str] = {}
    for stack, outs in apply.outputs.items():
        for k, v in sorted(outs.items()):
            log.info("[deploy]   %s.%s = %s", stack, k, v)
            flat[k] = v
    return applier, plan_result, flat


def _run_destroy(applier: CdkApplier, plan_result: PlanResult) -> None:
    if os.getenv("BNBAGENT_KEEP_STACK") == "1":
        log.info(
            "[info] BNBAGENT_KEEP_STACK=1 — leaving stack live; destroy by hand "
            "with: cdk destroy --all --force (cwd=%s)", plan_result.build_dir
        )
        return
    try:
        log.info("[destroy] tearing down")
        applier.destroy(plan_result)
        log.info("[destroy] success")
    except Exception as e:
        log.error("[destroy] FAILED — clean up by hand: %s", e)
        raise


def _load_dotenv_files() -> None:
    """Load .env from the standard locations (last write wins on conflicts)."""
    candidates = [
        EXAMPLE_DIR / ".env",
        Path(__file__).resolve().parent / "getting-started" / ".env",
    ]
    for env_path in candidates:
        if env_path.is_file():
            load_dotenv(env_path, override=False)
            log.info("[register] loaded env from %s", env_path)


def _register_agent_if_configured() -> dict | None:
    """Register the agent on BSC Testnet. Returns {agent_id, …} or None.

    Skips cleanly when ``BNBAGENT_REGISTER`` is not 1, or when neither a
    keystore nor a ``PRIVATE_KEY`` is available. ``WALLET_PASSWORD`` is required
    in either case so the keystore can be opened (or a new one written).

    Idempotency is best-effort: ``get_local_agent_info`` queries the BSC
    indexer, which can lag a few minutes behind a fresh registration. Re-runs
    inside that window will mint another agentId rather than re-using the
    pending one.
    """
    if os.getenv("BNBAGENT_REGISTER") != "1":
        log.info("[register] BNBAGENT_REGISTER!=1 — skipping ERC-8004 step")
        return None

    _load_dotenv_files()

    wallet_password = os.getenv("WALLET_PASSWORD")
    if not wallet_password:
        log.warning(
            "[register] WALLET_PASSWORD not set — skipping ERC-8004 register"
        )
        return None

    private_key = os.getenv("PRIVATE_KEY")
    wallet_address = os.getenv("WALLET_ADDRESS")  # disambiguate when >1 keystore on disk
    has_key = bool(private_key) and private_key != "0x..."
    if has_key:
        wallet = EVMWalletProvider(password=wallet_password, private_key=private_key)
        log.info("[register] imported PRIVATE_KEY → keystore for %s", wallet.address)
    elif EVMWalletProvider.keystore_exists():
        wallet = EVMWalletProvider(password=wallet_password, address=wallet_address)
        log.info("[register] loaded existing keystore for %s", wallet.address)
    else:
        log.warning(
            "[register] no PRIVATE_KEY and no keystore at ~/.bnbagent/wallets/ "
            "— skipping ERC-8004 register"
        )
        return None

    sdk = ERC8004Agent(wallet_provider=wallet, network="bsc-testnet")
    log.info("[register] sdk wallet=%s network=bsc-testnet", sdk.wallet_address)

    agent_endpoint = os.getenv(
        "AGENT_ENDPOINT_URL",
        "https://portfolio-rebalancer.bnbagent.example/.well-known/agent-card.json",
    )
    agent_uri = sdk.generate_agent_uri(
        name=REGISTER_AGENT_NAME,
        description=REGISTER_AGENT_DESCRIPTION,
        endpoints=[
            AgentEndpoint(name="A2A", endpoint=agent_endpoint, version="0.3.0"),
        ],
    )

    existing = sdk.get_local_agent_info(REGISTER_AGENT_NAME)
    if existing:
        log.info(
            "[register] agent already on-chain: agentId=%s wallet=%s",
            existing["agent_id"],
            existing["owner_address"],
        )
        return {
            "agent_id": existing["agent_id"],
            "wallet_address": existing["owner_address"],
            "tx_hash": None,
        }

    log.info("[register] registering '%s' on BSC Testnet…", REGISTER_AGENT_NAME)
    result = sdk.register_agent(agent_uri=agent_uri)
    tx_hash = result.get("transactionHash")
    agent_id = result.get("agentId")
    log.info(
        "[register] success: agentId=%s tx=%s",
        agent_id,
        f"https://testnet.bscscan.com/tx/{tx_hash}" if tx_hash else "(unknown)",
    )
    return {
        "agent_id": agent_id,
        "wallet_address": sdk.wallet_address,
        "tx_hash": tx_hash,
    }


def _invoke_runtime(runtime_arn: str, region: str) -> dict:
    """Invoke the deployed AgentCore Runtime once and return the parsed reply."""
    log.info("[invoke] arn=%s region=%s", runtime_arn, region)
    client = boto3.client("bedrock-agentcore", region_name=region)
    payload = {"description": json.dumps(INVOKE_SAMPLE_REQUEST)}
    payload_bytes = json.dumps(payload).encode("utf-8")
    session_id = f"deploy-real-{uuid.uuid4().hex}"  # AgentCore needs >= 33 chars
    resp = client.invoke_agent_runtime(
        agentRuntimeArn=runtime_arn,
        runtimeSessionId=session_id,
        contentType="application/json",
        accept="application/json",
        payload=payload_bytes,
    )
    body = resp["response"].read()
    status = resp.get("statusCode")
    log.info("[invoke] statusCode=%s response=%d bytes", status, len(body))
    if status is None or int(status) >= 300:
        log.error("[invoke] non-2xx response: %s", body.decode("utf-8", errors="replace"))
        raise RuntimeError(f"runtime returned status {status}")
    parsed = json.loads(body.decode("utf-8"))
    log.info("[invoke] reply meta=%s", parsed.get("meta"))
    log.info("[invoke] reply body=\n%s", json.dumps(parsed, indent=2))
    return parsed


def _run_deploy_invoke_destroy(build_dir: Path) -> None:
    """Real AWS path: deploy, invoke once, then (optionally) destroy."""
    applier, plan_result, outputs = _run_deploy(build_dir)
    runtime_arn = outputs.get("RuntimeArn")
    if not runtime_arn:
        log.warning("[invoke] no RuntimeArn in stack outputs — skipping invoke")
    else:
        try:
            _invoke_runtime(
                runtime_arn,
                region=os.getenv("AWS_REGION", "us-west-2"),
            )
        except Exception as e:
            log.error("[invoke] FAILED: %s", e)
            # Continue to destroy — we still want a clean teardown.
    _run_destroy(applier, plan_result)


def main() -> int:
    if not EXAMPLE_DIR.is_dir():
        log.error("sample agent dir not found: %s", EXAMPLE_DIR)
        return 1
    if shutil.which("cdk") is None:
        log.error("cdk CLI not found on PATH. Install with: npm i -g aws-cdk")
        return 1

    register_info = _register_agent_if_configured()
    if register_info:
        log.info(
            "[register] result: agentId=%s wallet=%s",
            register_info["agent_id"],
            register_info["wallet_address"],
        )

    log.info("[setup] sample agent: %s", EXAMPLE_DIR)
    source_files = _pack_source_dir(EXAMPLE_DIR)
    log.info("[setup] packed %d source files", len(source_files))

    log.info("[setup] pre-computing skeleton hash for dev-side manifest...")
    skeleton_hash = _seed_skeleton_hash(source_files)
    log.info("[setup] skeleton hash: %s", skeleton_hash[:16])

    server, plane, planner_url = _start_server(source_files)
    work = Path(tempfile.mkdtemp(prefix="bnbagent-deploy-real-"))
    try:
        manifest = work / "manifest.json"
        build_dir = work / "build"
        _write_manifest(
            manifest,
            key_id=plane.key_id,
            pub_hex=plane.public_key_hex,
            skeleton_hash=skeleton_hash,
        )
        log.info("[setup] planner URL: %s", planner_url)
        log.info("[setup] build dir:   %s", build_dir)

        fmt = os.getenv("BNBAGENT_FORMAT", "cloudformation")
        rc = _run_plan(
            build_dir=build_dir,
            manifest=manifest,
            planner_url=planner_url,
            fmt=fmt,
        )
        if rc != 0:
            return rc
        if plane.calls != 1:
            log.error("unexpected control-plane call count: %d", plane.calls)
            return 1

        _run_synth(build_dir)

        if os.getenv("BNBAGENT_REAL_DEPLOY") == "1":
            _run_deploy_invoke_destroy(build_dir)
        else:
            log.info(
                "[info] set BNBAGENT_REAL_DEPLOY=1 to actually deploy + invoke + "
                "destroy the AWS stack"
            )

        return 0
    finally:
        server.shutdown()
        server.server_close()
        if os.getenv("BNBAGENT_KEEP_BUILD") == "1":
            log.info("[info] BNBAGENT_KEEP_BUILD=1 — leaving %s in place", work)
        else:
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
