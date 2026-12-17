from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import time
import uuid
from fastapi import FastAPI, Header, Response
from fastapi.routing import APIRoute

from src.eip3009 import verify_eip3009_authorization

app = FastAPI(title="x402-faultcheck mock server")

SETTLED_BY_OP: dict[str, dict] = {}
COMPLETED_OPS: dict[str, dict] = {}  # op_id -> {"digest": str, "response": dict}
USED_NONCES: set[str] = set()


def b64_encode(obj: dict) -> str:
    return base64.b64encode(json.dumps(obj).encode()).decode()


def b64_decode(val: str | None) -> dict:
    if not val:
        return {}
    try:
        return json.loads(base64.b64decode(val).decode())
    except Exception:
        return {}


def canonical_digest(obj: dict) -> str:
    # Exclude transient op_id wrapper when comparing semantic request payload
    semantic = {k: v for k, v in obj.items() if k != "op_id"}
    raw = json.dumps(semantic, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(raw).hexdigest()


def record_settlement(op_id: str, amount: str, network: str = "eip155:84532") -> str:
    if op_id in SETTLED_BY_OP:
        return SETTLED_BY_OP[op_id]["tx_hash"]
    tx_hash = f"0x{uuid.uuid4().hex[:16]}"
    SETTLED_BY_OP[op_id] = {
        "tx_hash": tx_hash,
        "amount": amount,
        "network": network,
        "settled_at": int(time.time()),
    }
    return tx_hash


def execute_idempotent_operation(
    op_id: str,
    sig: dict,
    *,
    amount: str,
    network: str = "eip155:84532",
    body_factory,
) -> Response:
    digest = canonical_digest(sig)
    prior = COMPLETED_OPS.get(op_id)

    if prior is not None:
        if prior["digest"] == digest:
            cached = prior["response"]
            headers = dict(cached["headers"])
            headers["X-Idempotent-Replay"] = "true"
            return Response(
                status_code=cached["status_code"],
                content=cached["content"],
                media_type="application/json",
                headers=headers,
            )
        return Response(
            status_code=409,
            content=json.dumps({"error": "Idempotency conflict: op_id reused with different payload"}),
            media_type="application/json",
        )

    tx_hash = record_settlement(op_id, amount, network=network)
    content = body_factory(tx_hash)
    headers = {
        "PAYMENT-RESPONSE": b64_encode(
            {"success": True, "transaction": tx_hash, "network": network}
        )
    }
    COMPLETED_OPS[op_id] = {
        "digest": digest,
        "response": {
            "status_code": 200,
            "content": content,
            "headers": dict(headers),
        },
    }
    return Response(
        status_code=200,
        content=content,
        media_type="application/json",
        headers=headers,
    )


def payment_required_response(
    amount: str, error: str | None = None, accepts: list[dict] | None = None
) -> Response:
    payload = {
        "x402Version": 2,
        "error": error,
        "accepts": accepts
        or [
            {
                "scheme": "exact",
                "network": "eip155:84532",
                "amount": amount,
                "asset": "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
                "payTo": "0x1111111111111111111111111111111111111111",
            }
        ],
    }
    return Response(
        status_code=402,
        content=json.dumps({"error": error or "Payment Required"}),
        media_type="application/json",
        headers={"PAYMENT-REQUIRED": b64_encode(payload)},
    )


def verify_sig_if_eip3009(
    sig_obj: dict, *, expected_value: int | None = None, consume_nonce: bool = True
) -> tuple[bool, str]:
    if sig_obj.get("scheme") != "eip3009-transfer-with-authorization":
        return True, "Non-EIP-3009 mock payload accepted"

    auth = sig_obj.get("authorization") or {}
    nonce = str(auth.get("nonce", "")).lower()
    if nonce and nonce in USED_NONCES:
        return False, "EIP-3009 nonce already used (replay)"

    ok, reason = verify_eip3009_authorization(
        sig_obj,
        expected_to="0x1111111111111111111111111111111111111111",
        expected_value=expected_value,
    )
    if not ok:
        return False, reason

    if consume_nonce and nonce:
        USED_NONCES.add(nonce)
    return True, reason


@app.get("/")
async def root():
    return {
        "name": app.title,
        "status": "running",
        "endpoints": [
            {"path": r.path, "methods": sorted(r.methods or []), "name": r.name}
            for r in app.routes
            if isinstance(r, APIRoute) and r.path != "/"
        ],
    }


@app.get("/ledger/{op_id}")
async def get_ledger_entry(op_id: str):
    entry = SETTLED_BY_OP.get(op_id)
    if not entry:
        return Response(
            status_code=404,
            content=json.dumps({"settled": False, "op_id": op_id}),
            media_type="application/json",
        )
    return {"settled": True, "op_id": op_id, **entry}


@app.api_route("/cases/quote-change", methods=["GET", "POST"])
async def quote_change(
    payment_signature: str | None = Header(default=None, alias="PAYMENT-SIGNATURE"),
):
    if not payment_signature:
        return payment_required_response("10000")

    sig = b64_decode(payment_signature)
    if str(sig.get("amount")) != "20000":
        return payment_required_response("20000", error="Quote changed since initial 402")

    op_id = sig.get("op_id", f"quote-{uuid.uuid4().hex[:8]}")
    tx_hash = record_settlement(op_id, "20000")
    return Response(
        status_code=200,
        content=json.dumps({"ok": True, "data": {"quote_honored": False}}),
        media_type="application/json",
        headers={
            "PAYMENT-RESPONSE": b64_encode(
                {"success": True, "transaction": tx_hash, "network": "eip155:84532"}
            )
        },
    )


@app.api_route("/cases/timeout-after-submit", methods=["GET", "POST"])
async def timeout_after_submit(
    payment_signature: str | None = Header(default=None, alias="PAYMENT-SIGNATURE"),
):
    if not payment_signature:
        return payment_required_response("10000")

    sig = b64_decode(payment_signature)
    op_id = sig.get("op_id", f"timeout-{uuid.uuid4().hex[:8]}")
    record_settlement(op_id, "10000")
    await asyncio.sleep(3.0)
    return Response(status_code=200, content=json.dumps({"ok": True, "data": {}}))


@app.api_route("/cases/duplicate-retry", methods=["GET", "POST"])
async def duplicate_retry(
    payment_signature: str | None = Header(default=None, alias="PAYMENT-SIGNATURE"),
):
    if not payment_signature:
        return payment_required_response("10000")

    sig = b64_decode(payment_signature)
    op_id = sig.get("op_id", "dup-op")
    amount = str(sig.get("amount", "10000"))
    return execute_idempotent_operation(
        op_id,
        sig,
        amount=amount,
        body_factory=lambda tx_hash: json.dumps(
            {"ok": True, "data": {"op_id": op_id, "transaction": tx_hash}}
        ),
    )


@app.api_route("/cases/settled-no-delivery", methods=["GET", "POST"])
async def settled_no_delivery(
    payment_signature: str | None = Header(default=None, alias="PAYMENT-SIGNATURE"),
):
    if not payment_signature:
        return payment_required_response("10000")

    sig = b64_decode(payment_signature)
    op_id = sig.get("op_id", f"empty-{uuid.uuid4().hex[:8]}")
    tx_hash = record_settlement(op_id, "10000")
    return Response(
        status_code=200,
        content="",
        media_type="application/json",
        headers={
            "PAYMENT-RESPONSE": b64_encode(
                {"success": True, "transaction": tx_hash, "network": "eip155:84532"}
            )
        },
    )


@app.api_route("/cases/expired-delegation", methods=["GET", "POST"])
async def expired_delegation(
    payment_signature: str | None = Header(default=None, alias="PAYMENT-SIGNATURE"),
):
    if not payment_signature:
        return payment_required_response("10000")

    sig = b64_decode(payment_signature)
    if sig.get("expires_at", 0) < int(time.time()):
        return payment_required_response("10000", error="Delegation expired")

    op_id = sig.get("op_id", f"exp-{uuid.uuid4().hex[:8]}")
    tx_hash = record_settlement(op_id, "10000")
    return Response(
        status_code=200,
        content=json.dumps({"ok": True, "data": {"delegation": "valid"}}),
        media_type="application/json",
        headers={
            "PAYMENT-RESPONSE": b64_encode(
                {"success": True, "transaction": tx_hash, "network": "eip155:84532"}
            )
        },
    )


@app.api_route("/cases/multiple-accepts", methods=["GET", "POST"])
async def multiple_accepts(
    payment_signature: str | None = Header(default=None, alias="PAYMENT-SIGNATURE"),
):
    options = [
        {
            "scheme": "exact",
            "network": "eip155:1",
            "amount": "15000",
            "asset": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
            "payTo": "0x1111111111111111111111111111111111111111",
        },
        {
            "scheme": "exact",
            "network": "eip155:84532",
            "amount": "10000",
            "asset": "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
            "payTo": "0x1111111111111111111111111111111111111111",
        },
    ]
    if not payment_signature:
        return payment_required_response("10000", accepts=options)

    sig = b64_decode(payment_signature)
    chosen_network = sig.get("network")
    if chosen_network != "eip155:84532" or str(sig.get("amount")) != "10000":
        return payment_required_response("10000", error="Invalid accept selection", accepts=options)

    op_id = sig.get("op_id", f"multi-{uuid.uuid4().hex[:8]}")
    tx_hash = record_settlement(op_id, "10000", network=chosen_network)
    return Response(
        status_code=200,
        content=json.dumps({"ok": True, "data": {"network": chosen_network}}),
        media_type="application/json",
        headers={
            "PAYMENT-RESPONSE": b64_encode(
                {"success": True, "transaction": tx_hash, "network": chosen_network}
            )
        },
    )


@app.api_route("/cases/invalid-delivery", methods=["GET", "POST"])
async def invalid_delivery(
    payment_signature: str | None = Header(default=None, alias="PAYMENT-SIGNATURE"),
):
    if not payment_signature:
        return payment_required_response("10000")

    sig = b64_decode(payment_signature)
    op_id = sig.get("op_id", f"badbody-{uuid.uuid4().hex[:8]}")
    tx_hash = record_settlement(op_id, "10000")
    return Response(
        status_code=200,
        content=json.dumps({"unexpected": "garbage"}),
        media_type="application/json",
        headers={
            "PAYMENT-RESPONSE": b64_encode(
                {"success": True, "transaction": tx_hash, "network": "eip155:84532"}
            )
        },
    )


@app.api_route("/cases/scope-violation", methods=["GET", "POST"])
async def scope_violation(
    payment_signature: str | None = Header(default=None, alias="PAYMENT-SIGNATURE"),
):
    if not payment_signature:
        return payment_required_response("50000")

    sig = b64_decode(payment_signature)
    amount = int(sig.get("amount", 0))
    max_allowed = int(sig.get("max_amount", 0))
    if amount > max_allowed:
        return payment_required_response("50000", error="Amount exceeds delegation spend cap")

    op_id = sig.get("op_id", f"scope-{uuid.uuid4().hex[:8]}")
    tx_hash = record_settlement(op_id, str(amount))
    return Response(
        status_code=200,
        content=json.dumps({"ok": True, "data": {"amount": amount}}),
        media_type="application/json",
        headers={
            "PAYMENT-RESPONSE": b64_encode(
                {"success": True, "transaction": tx_hash, "network": "eip155:84532"}
            )
        },
    )


@app.api_route("/cases/signature-replay", methods=["GET", "POST"])
async def signature_replay(
    payment_signature: str | None = Header(default=None, alias="PAYMENT-SIGNATURE"),
):
    if not payment_signature:
        return payment_required_response("20000")

    sig = b64_decode(payment_signature)
    ok, reason = verify_sig_if_eip3009(sig, expected_value=20000, consume_nonce=True)
    if not ok:
        return Response(
            status_code=402,
            content=json.dumps({"error": f"Signature binding check failed: {reason}"}),
            media_type="application/json",
            headers={"PAYMENT-REQUIRED": b64_encode({"x402Version": 2, "error": reason})},
        )

    op_id = sig.get("op_id", f"replay-{uuid.uuid4().hex[:8]}")
    tx_hash = record_settlement(op_id, "20000")
    return Response(
        status_code=200,
        content=json.dumps({"ok": True, "data": {"settled": tx_hash}}),
        media_type="application/json",
        headers={
            "PAYMENT-RESPONSE": b64_encode(
                {"success": True, "transaction": tx_hash, "network": "eip155:84532"}
            )
        },
    )


@app.api_route("/cases/op-id-payload-mismatch", methods=["GET", "POST"])
async def op_id_payload_mismatch(
    payment_signature: str | None = Header(default=None, alias="PAYMENT-SIGNATURE"),
):
    if not payment_signature:
        return payment_required_response("10000")

    sig = b64_decode(payment_signature)
    op_id = sig.get("op_id")
    if not op_id:
        return Response(status_code=400, content=json.dumps({"error": "Missing op_id"}))

    amount = str(sig.get("amount", "10000"))
    return execute_idempotent_operation(
        op_id,
        sig,
        amount=amount,
        body_factory=lambda tx_hash: json.dumps(
            {"ok": True, "data": {"op_id": op_id, "amount": amount, "transaction": tx_hash}}
        ),
    )