# Forensic Case Report — CASE-TRAINING-001

**Title:** Training-lab suspicious login investigation  
**Status:** CLOSED  
**Lead Investigator:** Lead Investigator  
**Created:** 2026-12-27T01:59:28.605577Z  
**Updated:** 2026-12-27T01:59:29.660119Z  
**Report Generated:** 2026-12-27T01:59:29.739410Z  
**Tool:** Mirage Digital Forensics Investigation Workbench  

## Description

Fabricated SSH and HTTP training telemetry for chain-of-custody demonstration.

## Executive Summary

- ORIGINAL evidence items: 4
- WORKING copies: 1
- SHA-256 integrity checks recorded: 7
- Items with latest TAMPERED status: 1
- Chain-of-custody events: 3
- Investigator notes: 2

## Evidence Inventory & Current Hash Status

| ID | Kind | Filename | Category | Size (bytes) | SHA-256 | Latest Integrity | Acquired (UTC) | Parent |
|---|---|---|---|---:|---|---|---|---|
| EV-W0001 | WORKING | auth_training.log | log | 877 | 4d8458a3015271ab2f281f0d6b3f4387db9921ce4aefbe3fd894f59ae9a729ff | TAMPERED | 2026-12-27T01:59:28.976451Z | EV-0001 |
| EV-0001 | ORIGINAL | auth_training.log | log | 877 | 4d8458a3015271ab2f281f0d6b3f4387db9921ce4aefbe3fd894f59ae9a729ff | INTACT | 2026-12-27T01:59:28.687225Z | - |
| EV-0002 | ORIGINAL | endpoint_inventory.csv | csv | 539 | 2807b57327c1538b4d14fd0209244beca58c6c906eccd5adb7c15839681925fb | INTACT | 2026-12-27T01:59:28.730606Z | - |
| EV-0003 | ORIGINAL | analyst_seed_notes.txt | text | 836 | 751b7664ab9f916bc2c4863c84dd9da45444f1c3bb8e603ef9e258303d255008 | INTACT | 2026-12-27T01:59:28.772253Z | - |
| EV-0004 | ORIGINAL | web_access_training.log | log | 718 | a9ec132d132646566f84f5025afab20abb08ae2fec69582fced73807baefc35e | INTACT | 2026-12-27T01:59:28.813870Z | - |

## SHA-256 Integrity Verification History

| Checked (UTC) | Evidence | Result | Expected (prefix) | Observed (prefix) | Actor | Notes |
|---|---|---|---|---|---|---|
| 2026-12-27T01:59:28.847222Z | EV-0001 | INTACT | 4d8458a3015271ab... | 4d8458a3015271ab... | demo_investigator |  |
| 2026-12-27T01:59:28.876415Z | EV-0002 | INTACT | 2807b57327c1538b... | 2807b57327c1538b... | demo_investigator |  |
| 2026-12-27T01:59:28.905575Z | EV-0003 | INTACT | 751b7664ab9f916b... | 751b7664ab9f916b... | demo_investigator |  |
| 2026-12-27T01:59:28.940345Z | EV-0004 | INTACT | a9ec132d13264656... | a9ec132d13264656... | demo_investigator |  |
| 2026-12-27T01:59:29.015989Z | EV-W0001 | INTACT | 4d8458a3015271ab... | 4d8458a3015271ab... | demo_investigator |  |
| 2026-12-27T01:59:29.564278Z | EV-0001 | INTACT | 4d8458a3015271ab... | 4d8458a3015271ab... | demo_investigator |  |
| 2026-12-27T01:59:29.603319Z | EV-W0001 | TAMPERED | 4d8458a3015271ab... | 86dd4eeee77d3313... | demo_investigator | Unauthorised modification of working copy detected |

## Chain of Custody (append-only)

| Time (UTC) | Evidence | From | To | Reason | Recorded By |
|---|---|---|---|---|---|
| 2026-12-27T01:59:29.052071Z | EV-0001 | lab-operator | evidence-custodian | Sealed original transferred to simulated vault custodian | demo_investigator |
| 2026-12-27T01:59:29.072814Z | EV-W0001 | evidence-custodian | lead-investigator | Working copy issued for examination | demo_investigator |
| 2026-12-27T01:59:29.088915Z | CASE | lead-investigator | review-board | Case-level finding summary handed to training review board | demo_investigator |

## Investigator Notes

### Note #1 — demo_investigator (investigator) at 2026-12-27T01:59:29.106062Z

Synthetic failed SSH attempts originate from RFC 5737 documentation range 198.51.100.77; no real host involved.

### Note #2 — demo_admin (admin) at 2026-12-27T01:59:29.123349Z

Review confirms originals acquired read-only; working copy created before examination.

## Unified Investigation Timeline

| Timestamp (UTC) | Category | Actor | Summary | Detail |
|---|---|---|---|---|
| 2026-12-27T01:59:28.605577Z | CASE_EVENT | Lead Investigator | Case CASE-TRAINING-001 opened (Training-lab suspicious login investigation) | Fabricated SSH and HTTP training telemetry for chain-of-custody demonstration. |
| 2026-12-27T01:59:28.640040Z | CASE_STATUS_CHANGED | demo_investigator | Case Status Changed | OPEN-&gt;ACTIVE; reason=Evidence acquisition begins |
| 2026-12-27T01:59:28.687225Z | EVIDENCE_ACQUIRED | demo_investigator | ORIGINAL evidence EV-0001 recorded: auth_training.log | category=log sha256=4d8458a3015271ab... |
| 2026-12-27T01:59:28.730606Z | EVIDENCE_ACQUIRED | demo_investigator | ORIGINAL evidence EV-0002 recorded: endpoint_inventory.csv | category=csv sha256=2807b57327c1538b... |
| 2026-12-27T01:59:28.772253Z | EVIDENCE_ACQUIRED | demo_investigator | ORIGINAL evidence EV-0003 recorded: analyst_seed_notes.txt | category=text sha256=751b7664ab9f916b... |
| 2026-12-27T01:59:28.813870Z | EVIDENCE_ACQUIRED | demo_investigator | ORIGINAL evidence EV-0004 recorded: web_access_training.log | category=log sha256=a9ec132d13264656... |
| 2026-12-27T01:59:28.847222Z | INTEGRITY_CHECK | demo_investigator | SHA-256 check on EV-0001: INTACT | expected=4d8458a3015271ab... observed=4d8458a3015271ab... |
| 2026-12-27T01:59:28.876415Z | INTEGRITY_CHECK | demo_investigator | SHA-256 check on EV-0002: INTACT | expected=2807b57327c1538b... observed=2807b57327c1538b... |
| 2026-12-27T01:59:28.905575Z | INTEGRITY_CHECK | demo_investigator | SHA-256 check on EV-0003: INTACT | expected=751b7664ab9f916b... observed=751b7664ab9f916b... |
| 2026-12-27T01:59:28.940345Z | INTEGRITY_CHECK | demo_investigator | SHA-256 check on EV-0004: INTACT | expected=a9ec132d13264656... observed=a9ec132d13264656... |
| 2026-12-27T01:59:28.976451Z | EVIDENCE_ACQUIRED | demo_investigator | WORKING evidence EV-W0001 recorded: auth_training.log | category=log sha256=4d8458a3015271ab... |
| 2026-12-27T01:59:29.015989Z | INTEGRITY_CHECK | demo_investigator | SHA-256 check on EV-W0001: INTACT | expected=4d8458a3015271ab... observed=4d8458a3015271ab... |
| 2026-12-27T01:59:29.052071Z | CUSTODY_TRANSFER | demo_investigator | Custody EV-0001: lab-operator -&gt; evidence-custodian | Sealed original transferred to simulated vault custodian |
| 2026-12-27T01:59:29.072814Z | CUSTODY_TRANSFER | demo_investigator | Custody EV-W0001: evidence-custodian -&gt; lead-investigator | Working copy issued for examination |
| 2026-12-27T01:59:29.088915Z | CUSTODY_TRANSFER | demo_investigator | Custody CASE: lead-investigator -&gt; review-board | Case-level finding summary handed to training review board |
| 2026-12-27T01:59:29.106062Z | NOTE | demo_investigator | Investigator note #1 | Synthetic failed SSH attempts originate from RFC 5737 documentation range 198.51.100.77; no real host involved. |
| 2026-12-27T01:59:29.123349Z | NOTE | demo_admin | Investigator note #2 | Review confirms originals acquired read-only; working copy created before examination. |
| 2026-12-27T01:59:29.564278Z | INTEGRITY_CHECK | demo_investigator | SHA-256 check on EV-0001: INTACT | expected=4d8458a3015271ab... observed=4d8458a3015271ab... |
| 2026-12-27T01:59:29.603319Z | INTEGRITY_CHECK | demo_investigator | SHA-256 check on EV-W0001: TAMPERED | Unauthorised modification of working copy detected |
| 2026-12-27T01:59:29.662127Z | CASE_STATUS_CHANGED | demo_admin | Case Status Changed | ACTIVE-&gt;CLOSED; reason=Training scenario concluded |

## Evidence Access History

| Accessed (UTC) | Evidence | Access Type | Actor | Detail |
|---|---|---|---|---|
| 2026-12-27T01:59:28.703426Z | EV-0001 | METADATA | demo_investigator | original acquired |
| 2026-12-27T01:59:28.747468Z | EV-0002 | METADATA | demo_investigator | original acquired |
| 2026-12-27T01:59:28.784720Z | EV-0003 | METADATA | demo_investigator | original acquired |
| 2026-12-27T01:59:28.826398Z | EV-0004 | METADATA | demo_investigator | original acquired |
| 2026-12-27T01:59:28.858335Z | EV-0001 | HASH_CHECK | demo_investigator | result=INTACT |
| 2026-12-27T01:59:28.888936Z | EV-0002 | HASH_CHECK | demo_investigator | result=INTACT |
| 2026-12-27T01:59:28.919612Z | EV-0003 | HASH_CHECK | demo_investigator | result=INTACT |
| 2026-12-27T01:59:28.951325Z | EV-0004 | HASH_CHECK | demo_investigator | result=INTACT |
| 2026-12-27T01:59:28.988852Z | EV-0001 | VIEW | demo_investigator | read to create working copy |
| 2026-12-27T01:59:29.032699Z | EV-W0001 | HASH_CHECK | demo_investigator | result=INTACT |
| 2026-12-27T01:59:29.506512Z | EV-0001 | VIEW | demo_investigator | evidence detail viewed |
| 2026-12-27T01:59:29.539432Z | EV-0001 | DOWNLOAD | demo_investigator | downloaded 877 bytes |
| 2026-12-27T01:59:29.576893Z | EV-0001 | HASH_CHECK | demo_investigator | result=INTACT |
| 2026-12-27T01:59:29.616026Z | EV-W0001 | HASH_CHECK | demo_investigator | result=TAMPERED |

## Conclusions

- Case CASE-TRAINING-001 is currently CLOSED, led by Lead Investigator.
- Inventory contains 4 ORIGINAL and 1 WORKING evidence item(s); 3 chain-of-custody transfer event(s) are recorded.
- No integrity discrepancy was recorded against ORIGINAL evidence in this synthetic training case.
- Tamper detection observed on WORKING copy/copies: EV-W0001. Original evidence remained unchanged.
- All data in this report is synthetic training material; findings apply only to the fabricated lab scenario.

---
_Synthetic training evidence only. No real private data or malware was used._
