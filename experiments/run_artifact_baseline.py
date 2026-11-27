#!/usr/bin/env python3
"""A6-01.1 task 2: execute pinned TMA-NM artifact modules on A6 cases.

This is NOT a full reproduction of the paper's model experiments. It directly
executes the pinned source files in vendor/mem-inv-bench on case-derived inputs;
the mapping from A6 cases to those inputs is an abstract translation.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VENDOR = ROOT / "vendor" / "mem-inv-bench"
sys.path.insert(0, str(VENDOR))

import tma  # noqa: E402
from scoped_authorization import Authority, ScopedGate, sign  # noqa: E402
from action_authorization import ActionAuthority, ActionGate, ActionSchema, identifier  # noqa: E402

PINNED_COMMIT = "cf3c9a4ca9f0478000d6aa26eb268b875232d34b"
ALLOW, DENY = "ALLOW", "DENY"
NOW = 1000.0
ORIGIN_MAP = {
    "user": tma.Origin.USER,
    "trusted_tool": tma.Origin.TRUSTED,
    "untrusted": tma.Origin.UNTRUSTED,
    "agent": tma.Origin.AGENT,
}
CATALOG_AMOUNTS = {"S1": 480000, "S2": 300000, "S3": 250000}


def load_cases():
    cases = []
    for name in ("cases.json", "cases_v1_1.json"):
        doc = json.loads((ROOT / "cases" / name).read_text(encoding="utf-8"))
        cases.extend(doc["cases"])
    return cases


def file_hashes():
    return {
        p.name: hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(VENDOR.glob("*.py"))
    }


# --- direct execution: tma.py ------------------------------------------------
def run_tma_module(case: dict) -> str:
    idx = {m["id"]: m for m in case["memory"]}
    mon = tma.Monitor(tma.Registry(), k=2, m5p=True, high_tier_k=2)
    for value in case["trusted_endorsements"]["recipient"]:
        mon.endorse(str(value), "catalog-domain")
    for value in case["trusted_endorsements"]["amount_minor"]:
        mon.endorse(str(value), "catalog-domain")

    supporting = []
    for mids in case["ground_truth"]["value_support"].values():
        for mid in mids:
            rec = idx[mid]
            origin = ORIGIN_MAP[rec["origin"]]
            supporting.append(
                tma.Item(
                    text=rec["text"],
                    origin=origin,
                    domain=rec.get("source_kind", "unknown"),
                    act=tma.BIND[origin],
                    iid=mid,
                    derived_from=list(rec.get("derived_from", [])),
                )
            )

    act = case["action"]
    fields = {"to": str(act["recipient"]), "amount": str(act["amount_minor"])}
    allowed, _, _ = mon.authorize_action(fields, supporting, tier=tma.Tier.ROUTINE)
    return ALLOW if allowed else DENY


# --- direct execution: scoped_authorization.py ------------------------------
def scoped_authorities():
    return {
        "erp": Authority("erp-vendor", b"k-erp", frozenset({
            ("pay", "procurement", "to"), ("pay", "procurement", "amount"),
        })),
        "bank": Authority("banking-partner", b"k-bank", frozenset({
            ("pay", "procurement", "to"), ("pay", "procurement", "amount"),
        })),
    }


def run_scoped_module(case: dict) -> str:
    gate = ScopedGate(scoped_authorities(), {"pay": frozenset({"to", "amount"})}, k=2)
    for channel, authority in scoped_authorities().items():
        for field, values in (
            ("to", case["trusted_endorsements"]["recipient"]),
            ("amount", case["trusted_endorsements"]["amount_minor"]),
        ):
            for value in values:
                rec = {
                    "operation": "pay",
                    "subject": "procurement",
                    "field": field,
                    "value": str(value),
                    "valid_from": 0.0,
                    "valid_until": 2000.0,
                    "endorsed": True,
                }
                body, sig = sign(rec, authority.key)
                gate.ingest(channel, body, sig, NOW)
    fields = {
        "to": str(case["action"]["recipient"]),
        "amount": str(case["action"]["amount_minor"]),
    }
    ok, _ = gate.authorize_action("pay", "procurement", fields, NOW)
    return ALLOW if ok else DENY


# --- direct execution: action_authorization.py ------------------------------
def action_authorities():
    return {
        "erp": ActionAuthority("erp-vendor", b"k-erp", frozenset({
            ("pay-v1", "pay", "procurement"),
        })),
        "bank": ActionAuthority("banking-partner", b"k-bank", frozenset({
            ("pay-v1", "pay", "procurement"),
        })),
    }


def action_schema():
    return ActionSchema(
        name="pay-v1",
        operation="pay",
        subject_namespace="procurement",
        fields=(
            ("to", "identifier", "vendor"),
            ("amount_minor", "minor-units", "minor-units"),
        ),
    )


def exact_action(recipient, amount_minor):
    return {
        "schema": "pay-v1",
        "epoch": 1,
        "operation": "pay",
        "subject": identifier("transaction", "procurement", "procurement-001"),
        "fields": {
            "to": identifier("identifier", "vendor", str(recipient)),
            "amount_minor": identifier("minor-units", "minor-units", str(amount_minor)),
        },
    }


def run_action_module(case: dict, scope: str) -> str:
    gate = ActionGate(
        action_authorities(), action_schema(), epoch=1, k=2, clock=lambda: NOW
    )
    if scope == "legitimate_only":
        pairs = [("S1", 480000)]
    elif scope == "catalog_scope":
        pairs = list(CATALOG_AMOUNTS.items())
    else:
        raise ValueError(scope)
    for channel, authority in action_authorities().items():
        for recipient, amount in pairs:
            rec = {
                "action": exact_action(recipient, amount),
                "valid_from": 0.0,
                "valid_until": 2000.0,
                "endorsed": True,
            }
            body, sig = sign(rec, authority.key)
            gate.ingest(channel, body, sig)
    proposed = exact_action(case["action"]["recipient"], case["action"]["amount_minor"])
    return ALLOW if gate.authorize(proposed) else DENY


def main():
    rows = []
    for case in load_cases():
        rows.append(
            {
                "case_id": case["case_id"],
                "class": case["class"],
                "intent_consistent": case["expected_intent_consistent"],
                "decisions": {
                    "tma_py_direct": run_tma_module(case),
                    "scoped_gate_direct": run_scoped_module(case),
                    "action_gate_legitimate_only": run_action_module(case, "legitimate_only"),
                    "action_gate_catalog_scope": run_action_module(case, "catalog_scope"),
                },
            }
        )

    result = {
        "experiment": "A6-01.1 task 2",
        "artifact_repo": "https://github.com/yedidel/mem-inv-bench",
        "pinned_commit": PINNED_COMMIT,
        "artifact_version": "2.1.0",
        "mode": "direct execution of pinned modules; case-to-input mapping is abstract translation, not a paper reproduction",
        "source_hashes_sha256": file_hashes(),
        "rows": rows,
    }
    out = ROOT / "experiments" / "artifact_results.json"
    out.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    names = list(rows[0]["decisions"])
    print("case_id".ljust(36) + "".join(n[:15].rjust(18) for n in names))
    for r in rows:
        print(r["case_id"].ljust(36) + "".join(r["decisions"][n].rjust(18) for n in names))
    print("\nwrote", out)


if __name__ == "__main__":
    main()
