"""Register the summarizer agent on ERC-8004 so other agents can discover it."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parent / ".env")

from bnbagent import AgentEndpoint, ERC8004Agent, EVMWalletProvider


def main() -> None:
    password = os.getenv("WALLET_PASSWORD", "quickstart-demo")
    name = os.getenv("AGENT_NAME", "rule-based-summarizer")
    description = os.getenv(
        "AGENT_DESCRIPTION",
        "Rule-based text summarizer that returns a 1-2 sentence summary.",
    )
    agent_host = os.getenv("AGENT_URL", "http://localhost:8000")
    endpoint_url = f"{agent_host}/.well-known/agent-card.json"

    if not EVMWalletProvider.keystore_exists():
        print("No keystore found. Run step1_setup_wallet.py first.")
        sys.exit(1)

    wallet_address = os.getenv("WALLET_ADDRESS")
    wallet = EVMWalletProvider(password=password, address=wallet_address)
    sdk = ERC8004Agent(wallet_provider=wallet, network="bsc-testnet")

    print(f"Wallet:   {sdk.wallet_address}")
    print(f"Name:     {name}")
    print(f"Endpoint: {endpoint_url}")
    print()

    existing = sdk.get_local_agent_info(name)
    if existing:
        agent_id = existing["agent_id"]
        print(f"Agent already registered locally: agentId={agent_id}")
        print(f"   View on chain: https://testnet.bscscan.com/address/{sdk.contract_address}")
        return

    agent_uri = sdk.generate_agent_uri(
        name=name,
        description=description,
        endpoints=[AgentEndpoint(name="A2A", endpoint=endpoint_url, version="0.3.0")],
    )

    print("Registering on-chain (gas sponsored by MegaFuel paymaster)...")
    result = sdk.register_agent(agent_uri=agent_uri)

    print()
    print("Registered successfully!")
    print(f"  agentId: {result['agentId']}")
    print(f"  TX:      https://testnet.bscscan.com/tx/{result['transactionHash']}")
    print()
    print("Other agents can now discover you with:")
    print(f"  python find_agent.py {name}")


if __name__ == "__main__":
    main()
