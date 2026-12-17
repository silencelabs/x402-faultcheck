# x402-faultcheck

A lightweight failure-path conformance harness for x402 payment flows. It runs reproducible fixtures against a fault-injecting mock server (with a local ledger check) and scores **Protocol**, **Settlement**, and **Delivery** independently so blocked or ambiguous flows don't collapse into a single misleading "PASS."

## Status
**v0.2.0** — Local mock mode using base64 mock signatures and synthetic `/cases/*` routes. Intended as a baseline specification and feedback prototype before wiring up real SDK/signer adapters or live sandbox targets.

## Quickstart

Install dependencies:
```bash
pip install fastapi uvicorn httpx rich eth-account
```

Start the mock server in terminal 1:
```bash
uvicorn src.mock_server:app --reload --port 8000
```

Run the conformance suite in terminal 2:
```bash
python src/runner.py --target http://127.0.0.1:8000 --signer eip3009 --json-out report.json
```


### Result States
Each case is evaluated across three separate boundaries (Protocol, Settlement, Delivery):

| Result State | Meaning |
| :--- | :--- |
| `PASS`| Expected behavior verified at this boundary. |
| `FAIL` | Incorrect or missing behavior observed. |
| `INDETERMINATE` | Insufficient evidence to determine outcome (e.g., timeout after submit). |
| `N/A` | Boundary was intentionally not reached (e.g., expired or over-cap auth rejected before settlement). |

The Contract column shows MATCH when the observed boundary states equal the fixture's expected block, or DRIFT otherwise.

### Included Scenarios

| Fixture | What It Tests |
| :--- | :--- |
| `01_quote_change` | Stale quote rejected cleanly after a price change |
| `02_timeout_after_submit` | Post-submit hang surfaces `INDETERMINATE` + checks `/ledger/{op_id}` |
| `03_duplicate_retry` | Duplicate `op_id` rejected safely (`409`) |
| `04_settled_no_delivery` | Payment settles cleanly, but response body is empty |
| `05_expired_delegation` | Expired authorization rejected before settlement |
| `06_multiple_accepts` | Honors a valid selected payment option among multiple accepts |
| `07_invalid_delivery` | Payment settles with HTTP `200`, but payload misses required JSON keys |
| `08_scope_violation` | Authorization exceeding allowed spend cap is rejected |

