"""A small HTTP sidecar so services in any language can write to a ledger.

Endpoints (JSON in, JSON out):
  POST /v1/decisions                    record a decision
  POST /v1/decisions/{id}/reviews       record a human review
  POST /v1/decisions/{id}/outcome       record the final outcome
  GET  /v1/decisions/{id}               the decision's trail
  GET  /v1/head                         the latest entry's sequence number and hash
  GET  /v1/verify                       verify the chain

If DECISION_LEDGER_TOKEN is set, every request needs `Authorization: Bearer <token>`.
It listens on 127.0.0.1 by default.
"""

from __future__ import annotations

import hmac
import json
import re
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .checker import build_trails
from .ledger import Entry, Ledger, LedgerError, verify_file

MAX_BODY = 1_000_000
ROUTE = re.compile(r"^/v1/decisions/([^/]+)(?:/(reviews|outcome))?$")


def entry_json(entry: Entry) -> dict[str, Any]:
    return {
        "seq": entry.seq,
        "at": entry.at,
        "kind": entry.kind,
        "decision_id": entry.decision_id,
        "hash": entry.hash,
        "erased": entry.erased,
        "payload": entry.payload,
    }


def make_handler(ledger: Ledger, token: str | None) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "decision-ledger"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return  # Keep request bodies out of server logs.

        def _send(self, status: int, body: dict[str, Any]) -> None:
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _authorised(self) -> bool:
            if not token:
                return True
            supplied = self.headers.get("Authorization", "")
            if hmac.compare_digest(supplied.encode(), f"Bearer {token}".encode()):
                return True
            self._send(HTTPStatus.UNAUTHORIZED, {"error": "missing or wrong bearer token"})
            return False

        def _body(self) -> dict[str, Any] | None:
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_BODY:
                self._send(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "body too large"})
                return None
            try:
                data = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                self._send(HTTPStatus.BAD_REQUEST, {"error": "body is not valid JSON"})
                return None
            if not isinstance(data, dict):
                self._send(HTTPStatus.BAD_REQUEST, {"error": "body must be a JSON object"})
                return None
            return data

        def do_POST(self) -> None:  # noqa: N802
            if not self._authorised():
                return
            body = self._body()
            if body is None:
                return
            at = body.pop("at", None)
            try:
                if self.path == "/v1/decisions":
                    decision_id = body.pop("decision_id", None)
                    entry = ledger.record_decision(body, decision_id=decision_id, at=at)
                else:
                    match = ROUTE.match(self.path)
                    if not match or not match.group(2):
                        self._send(HTTPStatus.NOT_FOUND, {"error": "unknown path"})
                        return
                    decision_id, kind = match.group(1), match.group(2)
                    if not ledger.has_decision(decision_id):
                        self._send(HTTPStatus.NOT_FOUND, {"error": f"no decision {decision_id}"})
                        return
                    if kind == "reviews":
                        entry = ledger.record_review(decision_id, body, at=at)
                    else:
                        entry = ledger.record_outcome(decision_id, body, at=at)
            except LedgerError as exc:
                self._send(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self._send(HTTPStatus.CREATED, {"decision_id": entry.decision_id, "seq": entry.seq, "hash": entry.hash})

        def do_GET(self) -> None:  # noqa: N802
            if not self._authorised():
                return
            if self.path == "/v1/head":
                seq, head = ledger.head()
                self._send(HTTPStatus.OK, {"seq": seq, "hash": head})
                return
            if self.path == "/v1/verify":
                result = verify_file(ledger.path)
                self._send(
                    HTTPStatus.OK,
                    {
                        "ok": result.ok,
                        "entries": result.entries,
                        "head": result.head,
                        "problems": [p.__dict__ for p in result.problems],
                    },
                )
                return
            match = ROUTE.match(self.path)
            if match and not match.group(2):
                for trail in build_trails(ledger.entries()):
                    if trail.id == match.group(1):
                        self._send(
                            HTTPStatus.OK,
                            {
                                "decision": entry_json(trail.decision),
                                "reviews": [entry_json(e) for e in trail.reviews],
                                "outcomes": [entry_json(e) for e in trail.outcomes],
                            },
                        )
                        return
                self._send(HTTPStatus.NOT_FOUND, {"error": f"no decision {match.group(1)}"})
                return
            self._send(HTTPStatus.NOT_FOUND, {"error": "unknown path"})

    return Handler


def make_server(
    ledger: Ledger, host: str = "127.0.0.1", port: int = 8765, token: str | None = None
) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), make_handler(ledger, token))
