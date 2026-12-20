"""Local file-based approval queue with HMAC-signed requests/decisions and optional HTTPS webhook.

Security properties enforced:
- Requires an explicit HMAC signing key (`ZENITH_SIGNING_KEY` or `ZENITH_AUDIT_KEY`); refuses queue mode if absent.
- Pending requests carry a random 128-bit ID, redacted argument summary, expiry, SHA-256 request_hash, and HMAC.
- Decisions are verified for HMAC signature, matching request ID and request_hash, expiry, and single-use consumption.
- Optional webhook notifications use HTTPS only, follow zero redirects, enforce a 5s timeout, retry once,
  and never include raw arguments or secrets.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from zenith.core.audit import redact_sensitive_values
from zenith.core.types import Decision
from zenith.proxy.tty_prompt import ApprovalOutcome


def resolve_queue_signing_key(explicit_key: Optional[str] = None) -> Optional[str]:
    """Return signing key from explicit arg, ZENITH_SIGNING_KEY, or ZENITH_AUDIT_KEY."""
    if explicit_key:
        return explicit_key
    return os.environ.get("ZENITH_SIGNING_KEY") or os.environ.get("ZENITH_AUDIT_KEY")


def _sign_digest(key: str, digest: str) -> str:
    return hmac.new(key.encode("utf-8"), digest.encode("utf-8"), hashlib.sha256).hexdigest()


def _canonical_hash(payload: Dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(payload, sort_keys=True, default=str).encode("utf-8")).hexdigest()


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        raise urllib.error.HTTPError(
            req.full_url, code, f"Redirects are disabled for approval webhooks ({code})", headers, fp
        )


_ORIG_URLOPEN = urllib.request.urlopen


def send_webhook_notification(webhook_url: str, request_record: Dict[str, Any]) -> bool:
    """Send a Slack-compatible HTTPS webhook notification without raw args. Never raises or approves."""
    parsed = urllib.parse.urlsplit(webhook_url)
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        sys.stderr.write("[zenith-approval] Refusing non-HTTPS webhook URL.\n")
        return False

    req_id = str(request_record.get("id", ""))
    tool_name = str(request_record.get("tool_name", ""))
    rule_id = str(request_record.get("rule_id") or "default")
    summary = json.dumps(request_record.get("args_summary", {}), sort_keys=True)
    text = (
        f"Zenith Approval Required: tool={tool_name} rule={rule_id} id={req_id}\n"
        f"Redacted summary: {summary}\n"
        f"Approve: zenith approvals approve {req_id}\n"
        f"Deny:    zenith approvals deny {req_id}"
    )
    body = json.dumps({"text": text}).encode("utf-8")

    opener = urllib.request.build_opener(_NoRedirectHandler())
    for attempt in range(2):
        req = urllib.request.Request(
            webhook_url,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            call = opener.open if urllib.request.urlopen is _ORIG_URLOPEN else urllib.request.urlopen
            with call(req, timeout=5.0) as resp:
                _ = resp.read()
                return True
        except Exception as e:
            if attempt == 0:
                continue
            sys.stderr.write(f"[zenith-approval] Webhook notification failed: {e}\n")
    return False


class ApprovalQueue:
    """File-backed, HMAC-authenticated local approval queue."""

    def __init__(self, directory: Union[str, Path], signing_key: Optional[str] = None) -> None:
        self.directory = Path(directory)
        self.pending_dir = self.directory / "pending"
        self.decisions_dir = self.directory / "decisions"
        self.consumed_dir = self.directory / "consumed"
        self._explicit_key = signing_key

    def _require_key(self) -> str:
        key = resolve_queue_signing_key(self._explicit_key)
        if not key:
            raise ValueError(
                "Queue approval mode requires a signing key (set ZENITH_SIGNING_KEY or ZENITH_AUDIT_KEY)."
            )
        return key

    def create_request(
        self,
        tool_name: str,
        rule_id: Optional[str],
        args: Dict[str, Any],
        timeout_seconds: int = 300,
    ) -> Dict[str, Any]:
        key = self._require_key()
        self.pending_dir.mkdir(parents=True, exist_ok=True)
        self.decisions_dir.mkdir(parents=True, exist_ok=True)
        self.consumed_dir.mkdir(parents=True, exist_ok=True)

        now = time.time()
        req_id = secrets.token_hex(16)
        args_summary = redact_sensitive_values(args, key=key)
        core = {
            "id": req_id,
            "tool_name": tool_name,
            "rule_id": rule_id or "default",
            "args_summary": args_summary,
            "created_at": now,
            "expires_at": now + float(timeout_seconds),
        }
        req_hash = _canonical_hash(core)
        sig = _sign_digest(key, req_hash)
        record = dict(core)
        record["request_hash"] = req_hash
        record["signature"] = sig

        (self.pending_dir / f"{req_id}.json").write_text(json.dumps(record, indent=2), encoding="utf-8")
        return record

    def wait_for_decision(
        self,
        request_record: Dict[str, Any],
        timeout_seconds: float = 300.0,
        poll_interval: float = 0.1,
    ) -> Tuple[bool, str, float]:
        key = self._require_key()
        req_id = str(request_record["id"])
        expected_hash = str(request_record["request_hash"])
        consumed_marker = self.consumed_dir / f"{req_id}.done"
        dec_path = self.decisions_dir / f"{req_id}.json"

        t0 = time.monotonic()
        deadline = t0 + float(timeout_seconds)

        while time.monotonic() < deadline:
            if consumed_marker.exists():
                # Replay of an already-consumed decision is ignored; fail closed on timeout
                time.sleep(min(poll_interval, max(0.01, deadline - time.monotonic())))
                continue

            if dec_path.exists():
                try:
                    dec = json.loads(dec_path.read_text(encoding="utf-8"))
                    if (
                        isinstance(dec, dict)
                        and dec.get("id") == req_id
                        and dec.get("request_hash") == expected_hash
                        and dec.get("decision") in ("approved", "denied")
                    ):
                        core = {
                            "id": dec["id"],
                            "request_hash": dec["request_hash"],
                            "decision": dec["decision"],
                            "reason": dec.get("reason", ""),
                            "decided_at": dec["decided_at"],
                        }
                        expected_sig = _sign_digest(key, _canonical_hash(core))
                        if hmac.compare_digest(str(dec.get("signature", "")), expected_sig):
                            # Single-use consumption
                            consumed_marker.write_text(str(time.time()), encoding="utf-8")
                            pend_path = self.pending_dir / f"{req_id}.json"
                            if pend_path.exists():
                                pend_path.unlink()
                            approved = dec["decision"] == "approved"
                            outcome = "approved" if approved else "rejected"
                            return approved, outcome, (time.monotonic() - t0) * 1_000_000
                        sys.stderr.write(f"[zenith-approval] Ignored invalid signature on decision for {req_id}.\n")
                    else:
                        sys.stderr.write(f"[zenith-approval] Ignored mismatched decision for {req_id}.\n")
                except Exception as e:
                    sys.stderr.write(f"[zenith-approval] Ignored malformed decision for {req_id}: {e}\n")

            time.sleep(min(poll_interval, max(0.01, deadline - time.monotonic())))

        return False, "timed_out", (time.monotonic() - t0) * 1_000_000


def list_pending_requests(directory: Union[str, Path]) -> List[Dict[str, Any]]:
    pend_dir = Path(directory) / "pending"
    if not pend_dir.exists():
        return []
    out: List[Dict[str, Any]] = []
    for p in sorted(pend_dir.glob("*.json")):
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                out.append(data)
        except Exception:
            continue
    return out


def show_queue_request(directory: Union[str, Path], request_id: str) -> Dict[str, Any]:
    pend_path = Path(directory) / "pending" / f"{request_id}.json"
    if not pend_path.exists():
        raise FileNotFoundError(f"Pending approval request not found: {request_id}")
    data = json.loads(pend_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Invalid pending approval request format.")
    return data


def _write_decision(
    directory: Union[str, Path],
    request_id: str,
    decision: str,
    reason: str = "",
    signing_key: Optional[str] = None,
) -> Dict[str, Any]:
    key = resolve_queue_signing_key(signing_key)
    if not key:
        raise ValueError("Signing key required (set ZENITH_SIGNING_KEY or ZENITH_AUDIT_KEY).")

    q_dir = Path(directory)
    if (q_dir / "consumed" / f"{request_id}.done").exists():
        raise ValueError(f"Approval request '{request_id}' has already been consumed.")

    req = show_queue_request(q_dir, request_id)
    core_req = {k: req[k] for k in ("id", "tool_name", "rule_id", "args_summary", "created_at", "expires_at")}
    req_hash = _canonical_hash(core_req)
    expected_req_sig = _sign_digest(key, req_hash)
    if req.get("request_hash") != req_hash or not hmac.compare_digest(str(req.get("signature", "")), expected_req_sig):
        raise ValueError(f"Pending request '{request_id}' failed signature verification.")

    if time.time() > float(req["expires_at"]):
        raise ValueError(f"Pending request '{request_id}' has expired and cannot be decided.")

    dec_core = {
        "id": request_id,
        "request_hash": req_hash,
        "decision": decision,
        "reason": reason,
        "decided_at": time.time(),
    }
    dec_sig = _sign_digest(key, _canonical_hash(dec_core))
    dec_record = dict(dec_core)
    dec_record["signature"] = dec_sig

    dec_dir = q_dir / "decisions"
    dec_dir.mkdir(parents=True, exist_ok=True)
    (dec_dir / f"{request_id}.json").write_text(json.dumps(dec_record, indent=2), encoding="utf-8")
    return dec_record


def approve_queue_request(
    directory: Union[str, Path],
    request_id: str,
    reason: str = "",
    signing_key: Optional[str] = None,
) -> Dict[str, Any]:
    return _write_decision(directory, request_id, "approved", reason=reason, signing_key=signing_key)


def deny_queue_request(
    directory: Union[str, Path],
    request_id: str,
    reason: str = "",
    signing_key: Optional[str] = None,
) -> Dict[str, Any]:
    return _write_decision(directory, request_id, "denied", reason=reason, signing_key=signing_key)


class QueueApprover:
    """Approver implementation backed by ApprovalQueue and optional HTTPS webhook."""

    def __init__(
        self,
        directory: Union[str, Path],
        timeout_seconds: int = 300,
        notify_webhook: Optional[str] = None,
        signing_key: Optional[str] = None,
    ) -> None:
        self.queue = ApprovalQueue(directory=directory, signing_key=signing_key)
        self.timeout_seconds = timeout_seconds
        self.notify_webhook = notify_webhook

    def request_approval(
        self,
        prompt_message: str,
        *,
        tool_name: str = "unknown",
        rule_id: Optional[str] = None,
        args: Optional[Dict[str, Any]] = None,
        timeout_seconds: int = 60,
        fallback: Decision = Decision.BLOCK,
    ) -> ApprovalOutcome:
        effective_timeout = self.timeout_seconds or timeout_seconds
        req = self.queue.create_request(
            tool_name=tool_name,
            rule_id=rule_id,
            args=args or {},
            timeout_seconds=effective_timeout,
        )
        if self.notify_webhook:
            send_webhook_notification(self.notify_webhook, req)
        approved, outcome, _ = self.queue.wait_for_decision(req, timeout_seconds=float(effective_timeout))
        return ApprovalOutcome(approved=approved, outcome=outcome)
