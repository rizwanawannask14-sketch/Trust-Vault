# THREATS.md - Trust Vault
Project by: Rizwana
Snovasys Fresher Hiring Challenge

## Threat Model
Trust Vault is a secure document sharing app. The main assets are:
- Documents (private content)
- Share links (who can access what)
- Audit log (proof of who did what)

Attacker can be: outsider guessing links, revoked user trying to re-access, or someone trying to tamper with audit history.

---

## Threat 1: Guessing Share Links / Brute Force
**Threat:** Attacker guesses `share_id` to access someone else's document.

**How we stop it:**
- `share_id` is generated with `uuid.uuid4().hex[:8]` - random, not sequential like 1, 2, 3.
- No list endpoint to enumerate all shares. You can only access if you know the exact share_id.
- Access with unknown share_id returns `404 - Share link not found`.

**Test that proves it:**
- GET `/access/invalid123` -> 404
- GET `/access/00000000` -> 404

## Threat 2: Revoked User Tries to Access Again
**Threat:** Owner revokes access, but old user tries the old link again.

**How we stop it:**
- Shares have `revoked` flag in SQLite (`0 = active, 1 = revoked`).
- Owner-only revoke via `POST /revoke/{share_id}` sets `revoked = 1`.
- Every access checks `if revoked == 1: return 403`.
- Revoked link never becomes active again.

**Test that proves it:**
- Create -> Share -> Access = 200 OK
- Revoke -> "Share revoked successfully"
- Access again with same share_id = `403 - Access revoked by owner`

## Threat 3: Tampering With Audit Log
**Threat:** Attacker edits / deletes audit log to hide their access.

**How we stop it:**
- Audit log is hash-chained. Each entry stores `prev_hash` and `hash`.
- `hash = SHA256(prev_hash + action + doc_id + share_id + shared_with + timestamp)`
- First entry uses `GENESIS` as prev_hash.
- Any change breaks the chain.

**Test that proves it:**
- GET `/verify` recomputes all hashes from scratch.
- If any entry changed -> `verified: false`
- Normal flow -> `verified: true`

## Threat 4: Accessing Document Without Share Link
**Threat:** Attacker tries to access document directly by doc_id.

**How we stop it:**
- There is NO endpoint `GET /document/{doc_id}`.
- Only way is via `GET /access/{share_id}` with a valid, non-revoked share.
- Share endpoint checks document exists first, else 404.

**Test that proves it:**
- Try to access with doc_id in `/access/{doc_id}` -> 404 Share link not found

## Threat 5: Data Loss on Server Restart (In-Memory Attack)
**Threat:** Server restarts and all documents / shares / audit are lost.

**How we stop it:**
- We use REAL SQLite database `trustvault.db`, not Python dicts.
- Tables: `documents`, `shares`, `audit` persist on disk.
- Restart server -> data still there.

**Test that proves it:**
- Create doc -> Stop server -> Start server again -> Audit still shows entries -> Verify still true

## Threat 6: Sharing Non-Existent Document
**Threat:** Attacker creates fake shares to confuse audit.

**How we stop it:**
- `POST /share` first checks `SELECT * FROM documents WHERE doc_id=?`
- If not found -> `404 - Document not found`, no share created, no audit entry.

**Test that proves it:**
- POST `/share` with `doc_id: "PASTE_YOUR_DOC_ID_HERE"` -> 404

---

## Summary
| Threat | Protection | Status |
| --- | --- | --- |
| Guessing links | Random UUID share_id | ✅ Protected |
| Revoked re-access | Revoked flag + 403 check | ✅ Protected |
| Audit tampering | SHA-256 hash chain + /verify | ✅ Protected |
| Direct doc access | No direct endpoint | ✅ Protected |
| Restart data loss | SQLite persistence | ✅ Protected |
| Fake share | Doc existence check | ✅ Protected |