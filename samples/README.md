# Synthetic Training Evidence Samples

**All files in this directory are fabricated training data.** They contain no real private information, no real credentials, no real malware, and no real network telemetry. IP addresses are taken from RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`). Hostnames, users, commands and timestamps are invented for the `CASE-TRAINING-001` lab scenario.

| File | Category | Purpose in demo |
|---|---|---|
| `auth_training.log` | `log` | Fabricated SSH authentication events from a synthetic training host |
| `endpoint_inventory.csv` | `csv` | Fabricated endpoint inventory for scope correlation |
| `analyst_seed_notes.txt` | `text` | Fabricated intake notes describing the lab exercise |
| `web_access_training.log` | `log` | Fabricated HTTP access log with suspicious-looking but harmless synthetic requests |

The demo script acquires these as ORIGINAL evidence, creates a WORKING copy of one, verifies integrity, then deliberately modifies only the working copy on disk to demonstrate TAMPERED detection.
