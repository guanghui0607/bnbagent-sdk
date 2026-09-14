"""Discover registered agents on the BSC Testnet ERC-8004 registry.

Usage:
    python find_agent.py                        # list 20 most recent agents
    python find_agent.py <name_substring>       # filter by name
    python find_agent.py --id <agent_id>        # show one agent's full details
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parent / ".env")

from bnbagent import ERC8004Agent, EVMWalletProvider


def _make_sdk() -> ERC8004Agent:
    password = os.getenv("WALLET_PASSWORD", "quickstart-demo")
    address = os.getenv("WALLET_ADDRESS")
    wallet = EVMWalletProvider(password=password, address=address)
    return ERC8004Agent(wallet_provider=wallet, network="bsc-testnet")


def list_agents(query: str | None, limit: int) -> None:
    sdk = _make_sdk()
    page_size = min(limit if not query else 100, 100)
    seen, matches, offset = 0, [], 0

    while seen < (1000 if query else limit):
        page = sdk.get_all_agents(limit=page_size, offset=offset)
        items = page.get("items", [])
        if not items:
            break

        for a in items:
            if not query or query.lower() in (a.get("name") or "").lower():
                matches.append(a)
                if not query and len(matches) >= limit:
                    break

        seen += len(items)
        offset += len(items)
        if page.get("total", 0) <= offset:
            break
        if not query and len(matches) >= limit:
            break

    if not matches:
        print(f"No agents found{f' matching {query!r}' if query else ''}.")
        return

    print(f"Found {len(matches)} agent(s):\n")
    for a in matches:
        services = a.get("services") or {}
        endpoints = (
            ", ".join(f"{n}={s.get('endpoint')}" for n, s in services.items())
            if isinstance(services, dict)
            else str(services)
        )
        print(f"  #{a.get('token_id'):<5} {a.get('name')}")
        print(f"         owner:   {a.get('owner_address')}")
        print(f"         desc:    {a.get('description')}")
        print(f"         scoring: {a.get('total_score', 0)}")
        if endpoints:
            print(f"         where:   {endpoints}")
        print()


def show_one(agent_id: int) -> None:
    sdk = _make_sdk()
    info = sdk.get_agent_info(agent_id)
    print(json.dumps(info, indent=2, default=str))


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("query", nargs="?", help="Substring to match against agent name")
    p.add_argument("--id", type=int, help="Show full details for a single agent ID")
    p.add_argument("--limit", type=int, default=20, help="Max agents to list (default 20)")
    args = p.parse_args()

    try:
        if args.id is not None:
            show_one(args.id)
        else:
            list_agents(args.query, args.limit)
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
