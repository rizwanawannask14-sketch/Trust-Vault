# 🔐 Trust Vault

**Revocable Document Sharing with Verifiable Audit Log**

Trust Vault is a secure backend API that lets you share documents with others,
take back access anytime (Revoke), and prove what happened with a tamper-proof
audit log.

Built with **Python + FastAPI**.

---

## ✨ Features

1.  **Create Document** - Create and store a document
2.  **Share Document** - Share with a specific person via `share_id`
3.  **Access Document** - Shared user can view the document
4.  **Revoke Access** - Owner can instantly take back access
5.  **Audit Log** - Every action is recorded with hash-chain
6.  **Verify Log** - Prove nobody tampered with the history

---

## 🛠️ Tech Stack

- **Language:** Python 3.10+
- **Framework:** FastAPI
- **Server:** Uvicorn
- **Hashing:** SHA-256 for audit chain
- **Database:** SQLite('trustvault.db)

---

## 📁 Project Structure
