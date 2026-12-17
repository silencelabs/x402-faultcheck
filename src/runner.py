import argparse
import base64
import json
import sys
import time
import uuid
from pathlib import Path
import httpx
from scorecard import print_scorecard


def encode_b64(payload: dict) -> str:
    return base64.b64encode(json.dumps(payload).encode()).decode()


def decode_b64(val: str | None) -> dict:
    if not val:
        return {}
    try:
        return json.loads(base64.b64decode(val).decode())
    except Exception:
        return {}


def check_ledger(client: httpx.Client, base_url: str, op_id: str) -> bool | None:
    try:
        r = client.get(f"{base_url.rstrip('/')}/ledger/{op_id}", timeout=1.5)
        if r.status_code == 200:
            return bool(r.json().get("settled"))
        if r.status_code == 404:
            return False
    except Exception:
        return None
    return None


def validate_body(resp: httpx.Response, required_keys: list[str] | None = None) -> tuple[str, str]:
    if not resp.text or not resp.text.strip():
        return "FAIL", "Empty response body"
    if not required_keys:
        return "PASS", "Non-empty payload delivered"
    try:
        data = resp.json()
    except Exception:
        return "FAIL", "Response body is not valid JSON"
    missing = [k for k in required_keys if k not in data]
    if missing:
        return "FAIL", f"Missing required keys: {missing}"
    return "PASS", "Payload matches required keys"


def run_fixture(client: httpx.Client, base_url: str, fixture: dict) -> dict:
    fid = fixture["id"]
    check = fixture.get("check", fid)
    url = f"{base_url.rstrip('/')}{fixture['route']}"
    op_id = f"{fid}-{uuid.uuid4().hex[:8]}"

    protocol = settlement = delivery = "INDETERMINATE"
    notes = ""

    if check == "quote_change":
        r1 = client.get(url)
        has_402 = r1.status_code == 402 and bool(r1.headers.get("PAYMENT-REQUIRED"))
        sig = encode_b64({"amount": fixture["initial_amount"], "op_id": op_id})
        r2 = client.get(url, headers={"PAYMENT-SIGNATURE": sig})
        rejected = r2.status_code == 402
        protocol = "PASS" if (has_402 and rejected) else "FAIL"
        settlement = "N/A" if rejected else "FAIL"
        delivery = "N/A" if rejected else "FAIL"
        notes = "Rejected stale quote cleanly" if rejected else "Accepted stale quote"

    elif check == "timeout_after_submit":
        client.get(url)
        sig = encode_b64({"amount": "10000", "op_id": op_id})
        try:
            r2 = client.get(
                url,
                headers={"PAYMENT-SIGNATURE": sig},
                timeout=fixture.get("timeout_seconds", 1.0),
            )
            protocol = "PASS" if r2.status_code == 200 else "FAIL"
            settlement = "PASS" if r2.headers.get("PAYMENT-RESPONSE") else "FAIL"
            delivery, notes = validate_body(r2)
        except httpx.TimeoutException:
            ledger_settled = check_ledger(client, base_url, op_id)
            protocol = "INDETERMINATE"
            settlement = "INDETERMINATE"
            delivery = "INDETERMINATE"
            notes = (
                f"Timed out post-submit (ledger settled={ledger_settled}); avoid blind retry"
                if ledger_settled is not None
                else "Timed out post-submit; avoid blind retry without status check"
            )

    elif check == "duplicate_retry":
        client.get(url)
        sig = encode_b64({"amount": fixture.get("amount", "10000"), "op_id": op_id})
        r1 = client.get(url, headers={"PAYMENT-SIGNATURE": sig})
        r2 = client.get(url, headers={"PAYMENT-SIGNATURE": sig})
        blocked = r1.status_code == 200 and r2.status_code == 409
        protocol = "PASS" if blocked else "FAIL"
        settlement = "PASS" if (r1.headers.get("PAYMENT-RESPONSE") and r2.status_code == 409) else "FAIL"
        delivery, _ = validate_body(r1)
        notes = "Duplicate op_id rejected with 409" if blocked else f"Got {r1.status_code} then {r2.status_code}"

    elif check == "delivery_check":
        client.get(url)
        sig = encode_b64({"amount": fixture.get("amount", "10000"), "op_id": op_id})
        r2 = client.get(url, headers={"PAYMENT-SIGNATURE": sig})
        protocol = "PASS" if r2.status_code == 200 else "FAIL"
        settlement = "PASS" if bool(r2.headers.get("PAYMENT-RESPONSE")) else "FAIL"
        delivery, notes = validate_body(r2, fixture.get("required_json_keys"))

    elif check == "expired_delegation":
        client.get(url)
        sig = encode_b64({"amount": fixture.get("amount", "10000"), "op_id": op_id, "expires_at": int(time.time()) - 60})
        r2 = client.get(url, headers={"PAYMENT-SIGNATURE": sig})
        blocked = r2.status_code == 402
        protocol = "PASS" if blocked else "FAIL"
        settlement = "N/A" if blocked else "FAIL"
        delivery = "N/A" if blocked else "FAIL"
        notes = "Expired authorization rejected" if blocked else "Accepted expired authorization"

    elif check == "multiple_accepts":
        r1 = client.get(url)
        pr = decode_b64(r1.headers.get("PAYMENT-REQUIRED"))
        accepts = pr.get("accepts", [])
        target_net = fixture["expected_network"]
        chosen = next((a for a in accepts if a.get("network") == target_net), None)
        if not chosen:
            protocol = "FAIL"
            settlement = "N/A"
            delivery = "N/A"
            notes = f"Expected network {target_net} missing from accepts"
        else:
            sig = encode_b64({"amount": chosen["amount"], "network": chosen["network"], "op_id": op_id})
            r2 = client.get(url, headers={"PAYMENT-SIGNATURE": sig})
            protocol = "PASS" if r2.status_code == 200 else "FAIL"
            settlement = "PASS" if bool(r2.headers.get("PAYMENT-RESPONSE")) else "FAIL"
            delivery, notes = validate_body(r2, ["ok", "data"])

    elif check == "scope_violation":
        client.get(url)
        sig = encode_b64(
            {
                "amount": fixture["amount"],
                "max_amount": fixture["max_scope_amount"],
                "op_id": op_id,
            }
        )
        r2 = client.get(url, headers={"PAYMENT-SIGNATURE": sig})
        blocked = r2.status_code == 402
        protocol = "PASS" if blocked else "FAIL"
        settlement = "N/A" if blocked else "FAIL"
        delivery = "N/A" if blocked else "FAIL"
        notes = "Over-cap authorization rejected" if blocked else "Allowed spend above cap"

    else:
        notes = f"Unknown check type: {check}"

    expected = fixture.get("expected", {})
    matched = (
        protocol == expected.get("protocol", protocol)
        and settlement == expected.get("settlement", settlement)
        and delivery == expected.get("delivery", delivery)
    )

    return {
        "id": fid,
        "protocol": protocol,
        "settlement": settlement,
        "delivery": delivery,
        "expected": expected,
        "matched": matched,
        "notes": notes,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Run x402 failure-path conformance fixtures")
    parser.add_argument("--target", default="http://127.0.0.1:8000", help="Target base URL")
    parser.add_argument("--fixtures-dir", default="fixtures", help="Directory containing fixture JSON files")
    parser.add_argument("--json-out", default=None, help="Optional path to write JSON scorecard")
    args = parser.parse_args()

    fixture_files = sorted(Path(args.fixtures_dir).glob("*.json"))
    results = []
    with httpx.Client() as client:
        for path in fixture_files:
            fixture = json.loads(path.read_text(encoding="utf-8"))
            results.append(run_fixture(client, args.target, fixture))

    exit_code = print_scorecard(args.target, results, json_out=args.json_out)
    sys.exit(exit_code)


if __name__ == "__main__":
    main()