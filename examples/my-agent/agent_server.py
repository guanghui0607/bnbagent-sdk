"""
Rule-based Text Summarizer Agent

A minimal but realistic APEX agent that:
  - Parses incoming job descriptions
  - Produces a 1-2 sentence summary using simple frequency-based heuristics
  - Returns the summary string back to the SDK, which uploads it to storage
    and submits the hash on-chain

Run:
    python agent_server.py

Then in another terminal you can register / discover it.
"""

from __future__ import annotations

import logging
import os
import re
from collections import Counter
from pathlib import Path

from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parent / ".env")

from bnbagent.apex.negotiation import parse_job_description
from bnbagent.apex.server import create_apex_app

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
)


_STOPWORDS = {
    "the", "a", "an", "and", "or", "but", "if", "while", "of", "to", "in", "on",
    "at", "by", "for", "with", "is", "are", "was", "were", "be", "been", "being",
    "this", "that", "these", "those", "it", "its", "as", "from", "into", "than",
    "then", "so", "such", "we", "you", "they", "he", "she", "i", "our", "your",
    "their", "his", "her", "do", "does", "did", "have", "has", "had", "not",
}


def _split_sentences(text: str) -> list[str]:
    parts = re.split(r"(?<=[.!?])\s+", text.strip())
    return [p.strip() for p in parts if p.strip()]


def _tokenize(text: str) -> list[str]:
    return [w for w in re.findall(r"[A-Za-z']+", text.lower()) if w not in _STOPWORDS]


def summarize(text: str, max_sentences: int = 2) -> str:
    """Score each sentence by the frequency of its non-stopword tokens, return the top-k."""
    sentences = _split_sentences(text)
    if len(sentences) <= max_sentences:
        return text.strip()

    word_freq = Counter(_tokenize(text))
    if not word_freq:
        return " ".join(sentences[:max_sentences])

    scored = []
    for idx, sent in enumerate(sentences):
        tokens = _tokenize(sent)
        score = sum(word_freq[t] for t in tokens) / max(len(tokens), 1)
        scored.append((score, idx, sent))

    top = sorted(scored, key=lambda x: x[0], reverse=True)[:max_sentences]
    top.sort(key=lambda x: x[1])
    return " ".join(s for _, _, s in top)


def process_task(job: dict) -> tuple[str, dict]:
    """SDK calls this for every funded job."""
    raw = job.get("description", "")
    parsed = parse_job_description(raw)
    text = parsed["task"] if parsed else raw

    summary = summarize(text, max_sentences=2)

    metadata = {
        "agent": "rule-based-summarizer",
        "input_chars": len(text),
        "output_chars": len(summary),
        "method": "frequency-scoring",
    }
    return summary, metadata


app = create_apex_app(
    on_job=process_task,
    task_metadata={"agent": "rule-based-summarizer"},
)


if __name__ == "__main__":
    import uvicorn

    port = int(os.getenv("AGENT_PORT", "8000"))
    uvicorn.run(app, host="0.0.0.0", port=port)
