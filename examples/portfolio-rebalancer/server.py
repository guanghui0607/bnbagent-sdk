"""HTTP server adapter for AWS Bedrock AgentCore Runtime.

AgentCore Runtime invokes a container by issuing HTTP requests to port 8080:

  - ``GET /ping`` — health probe; must return 200 with any body.
  - ``POST /invocations`` — invoke; receives the caller's payload as the
    request body and the runtime session id in the
    ``X-Amzn-Bedrock-AgentCore-Runtime-Session-Id`` header. The response body
    is returned verbatim to the caller.

This file wraps :func:`agent.process_task` (the developer-authored handler) in
that contract. The handler signature is ``(job: dict) -> (body: str, meta:
dict)``; we pass the parsed JSON request as the job and return ``body`` as
the response payload.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import traceback
from http.server import BaseHTTPRequestHandler, HTTPServer

import agent

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s: %(message)s")
log = logging.getLogger("agentcore-server")


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        if self.path.rstrip("/") == "/ping":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"status":"healthy"}')
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self):  # noqa: N802
        if self.path.rstrip("/") != "/invocations":
            self.send_response(404)
            self.end_headers()
            return
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length else b""
        try:
            job = json.loads(raw.decode("utf-8")) if raw else {}
        except json.JSONDecodeError as e:
            self._reply(400, {"error": f"request body is not JSON: {e}"})
            return
        try:
            body_str, meta = agent.process_task(job)
        except Exception as e:
            log.exception("process_task raised")
            self._reply(
                500,
                {"error": str(e), "traceback": traceback.format_exc()},
            )
            return
        try:
            body_obj = json.loads(body_str)
        except json.JSONDecodeError:
            body_obj = {"raw": body_str}
        self._reply(200, {"meta": meta, **body_obj})

    def _reply(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):  # quiet default access logs
        log.info("%s - %s", self.address_string(), fmt % args)


def main() -> int:
    port = int(os.getenv("PORT", "8080"))
    server = HTTPServer(("0.0.0.0", port), _Handler)
    log.info("agentcore-server listening on 0.0.0.0:%d", port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
