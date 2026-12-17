from __future__ import annotations

import asyncio
import base64
import json
import time
import uuid
from fastapi import FastAPI, Header, Response
from fastapi.routing import APIRoute

app = FastAPI(title="x402-faultcheck mock server")

# Keyed by op_id for unambiguous correlation across retries/timeouts
SETTLED_BY_OP: dict[str, dict] = {}
SEEN_OPS: set[str] = set()


def b64_encode(obj: dict) -> str:
    return base64.b64encode(json.dumps(obj).encode()).decode()


def b64_decode(val: str | None) -> dict:
    if not val:
        return {}
    try:
        return json.loads(base64.b64decode(val).decode())
    except Exception:
        return {"raw": val}


def record_settlement(op_id: str, amount: str, network: str = "eip155:84532") -> str:
    tx_hash = f"0x{uuid.uuid4().hex[:16]}"
    SETTLED_BY_OP[op_id] = {
        "tx_hash": tx_hash,
        "amount": amount,
        "network": network,
        "settled_at": int(time.time()),
    }
    return tx_hash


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
    if op_id in SEEN_OPS:
        return Response(
            status_code=409,
            content=json.dumps({"error": "Duplicate operation_id rejected safely"}),
            media_type="application/json",
        )

    SEEN_OPS.add(op_id)
    tx_hash = record_settlement(op_id, "10000")
    return Response(
        status_code=200,
        content=json.dumps({"ok": True, "data": {"op_id": op_id}}),
        media_type="application/json",
        headers={
            "PAYMENT-RESPONSE": b64_encode(
                {"success": True, "transaction": tx_hash, "network": "eip155:84532"}
            )
        },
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
    # Settles cleanly, returns HTTP 200, but body is malformed/missing required keys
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