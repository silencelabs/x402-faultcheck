from __future__ import annotations

import os
import time
from typing import Any
from eth_account import Account
from eth_account.messages import encode_typed_data

EIP3009_TYPES: dict[str, list[dict[str, str]]] = {
    "TransferWithAuthorization": [
        {"name": "from", "type": "address"},
        {"name": "to", "type": "address"},
        {"name": "value", "type": "uint256"},
        {"name": "validAfter", "type": "uint256"},
        {"name": "validBefore", "type": "uint256"},
        {"name": "nonce", "type": "bytes32"},
    ]
}


def make_throwaway_signer() -> Account:
    return Account.create()


def build_domain(
    *,
    name: str = "USDC",
    version: str = "2",
    chain_id: int = 84532,
    verifying_contract: str = "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
) -> dict[str, Any]:
    return {
        "name": name,
        "version": version,
        "chainId": chain_id,
        "verifyingContract": verifying_contract,
    }


def sign_eip3009_authorization(
    account: Account,
    *,
    to: str,
    value: int,
    valid_after: int | None = None,
    valid_before: int | None = None,
    nonce_hex: str | None = None,
    domain: dict[str, Any] | None = None,
) -> dict[str, Any]:
    now = int(time.time())
    auth = {
        "from": account.address,
        "to": to,
        "value": int(value),
        "validAfter": int(valid_after if valid_after is not None else 0),
        "validBefore": int(valid_before if valid_before is not None else now + 300),
        "nonce": nonce_hex or ("0x" + os.urandom(32).hex()),
    }
    typed_domain = domain or build_domain()
    signable = encode_typed_data(
        domain_data=typed_domain,
        message_types=EIP3009_TYPES,
        message_data=auth,
    )
    signed = account.sign_message(signable)
    sig_hex = "0x" + signed.signature.hex().removeprefix("0x")
    return {
        "scheme": "eip3009-transfer-with-authorization",
        "domain": typed_domain,
        "authorization": auth,
        "signature": sig_hex,
    }


def verify_eip3009_authorization(
    payload: dict[str, Any],
    *,
    expected_to: str | None = None,
    expected_value: int | None = None,
    now_ts: int | None = None,
) -> tuple[bool, str]:
    auth = payload.get("authorization") or {}
    sig_hex = payload.get("signature")
    domain = payload.get("domain") or build_domain()

    required_fields = ("from", "to", "value", "validAfter", "validBefore", "nonce")
    if not sig_hex or any(k not in auth for k in required_fields):
        return False, "Missing EIP-3009 authorization fields or signature"

    now = int(now_ts if now_ts is not None else time.time())
    if int(auth["validAfter"]) > now:
        return False, "Authorization not yet valid (validAfter)"
    if int(auth["validBefore"]) < now:
        return False, "Authorization expired (validBefore)"
    if expected_to and str(auth["to"]).lower() != str(expected_to).lower():
        return False, "Recipient (to) mismatch"
    if expected_value is not None and int(auth["value"]) != int(expected_value):
        return False, f"Value mismatch: expected {expected_value}, got {auth['value']}"

    try:
        signable = encode_typed_data(
            domain_data=domain,
            message_types=EIP3009_TYPES,
            message_data={
                "from": auth["from"],
                "to": auth["to"],
                "value": int(auth["value"]),
                "validAfter": int(auth["validAfter"]),
                "validBefore": int(auth["validBefore"]),
                "nonce": auth["nonce"],
            },
        )
        recovered = Account.recover_message(signable, signature=sig_hex)
    except Exception as exc:
        return False, f"Signature recovery failed: {exc}"

    if recovered.lower() != str(auth["from"]).lower():
        return False, f"Recovered signer {recovered} != from {auth['from']}"

    return True, "Valid EIP-3009 authorization"