"""Deploy module — LLM-direct deployment generator.

Implements the pipeline described in docs/01-design/12-llm-generated-deployment.md:
agent artefact -> LLM generator (requirements + cdk_files) -> linter rule pack
-> signed plan bundle -> dev-side cdk deploy.
"""

from __future__ import annotations

from typing import Any

from ..core.module import BNBAgentModule, ModuleInfo


class DeployModule(BNBAgentModule):
    def info(self) -> ModuleInfo:
        return ModuleInfo(
            name="deploy",
            version="0.2.0",
            description=(
                "LLM-direct deployment generator for dev-account AWS infra. "
                "Pinned model + prompt; signed linter rule pack; bounded fix loop."
            ),
        )

    def default_config(self) -> dict[str, Any]:
        return {
            "deploy_planner_endpoint": None,
            "deploy_planner_runtime_id": None,
            "deploy_rule_pack_version": "v1",
            "deploy_fix_loop_mode": "auto",
            "deploy_fix_loop_max_retries": 2,
        }


def create_module() -> DeployModule:
    return DeployModule()
