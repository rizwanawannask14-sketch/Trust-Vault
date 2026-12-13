import sqlite3
import hashlib
import uuid
import json
from datetime import datetime
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(title="Trust Vault")

DB = "trustvault.db"

def get_db():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    conn.execute("""CREATE TABLE IF NOT EXISTS documents (
        doc_id TEXT PRIMARY KEY,
        title TEXT,
        content TEXT
    )""")
    conn.execute("""CREATE TABLE IF NOT EXISTS shares (
        share_id TEXT PRIMARY KEY,
        doc_id TEXT,
        shared_with TEXT,
        revoked INTEGER DEFAULT 0
    )""")
    conn.execute("""CREATE TABLE IF NOT EXISTS audit (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        action TEXT,
        doc_id TEXT,
        share_id TEXT,
        shared_with TEXT,
        prev_hash TEXT,
        hash TEXT,
        timestamp TEXT
    )""")
    conn.commit()
    conn.close()

init_db()

def add_audit(action, doc_id=None, share_id=None, shared_with=None):
    conn = get_db()
    row = conn.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
    prev_hash = row["hash"] if row else "GENESIS"
    timestamp = datetime.utcnow().isoformat()
    data = f"{prev_hash}{action}{doc_id}{share_id}{shared_with}{timestamp}"
    curr_hash = hashlib.sha256(data.encode()).hexdigest()
    conn.execute(
        "INSERT INTO audit (action, doc_id, share_id, shared_with, prev_hash, hash, timestamp) VALUES (?,?,?,?,?,?,?)",
        (action, doc_id, share_id, shared_with, prev_hash, curr_hash, timestamp)
    )
    conn.commit()
    conn.close()

class CreateDoc(BaseModel):
    title: str
    content: str

class ShareDoc(BaseModel):
    doc_id: str
    shared_with: str

@app.get("/")
def home():
    return {"message": "Trust Vault is running"}

@app.post("/create")
def create_doc(doc: CreateDoc):
    doc_id = uuid.uuid4().hex[:8]
    conn = get_db()
    conn.execute("INSERT INTO documents VALUES (?,?,?)", (doc_id, doc.title, doc.content))
    conn.commit()
    conn.close()
    add_audit("CREATE", doc_id=doc_id)
    return {"doc_id": doc_id, "title": doc.title, "content": doc.content}

@app.post("/share")
def share_doc(data: ShareDoc):
    conn = get_db()
    doc = conn.execute("SELECT * FROM documents WHERE doc_id=?", (data.doc_id,)).fetchone()
    if not doc:
        conn.close()
        raise HTTPException(status_code=404, detail="Document not found")
    share_id = uuid.uuid4().hex[:8]
    conn.execute("INSERT INTO shares VALUES (?,?,?,0)", (share_id, data.doc_id, data.shared_with))
    conn.commit()
    conn.close()
    add_audit("SHARE", doc_id=data.doc_id, share_id=share_id, shared_with=data.shared_with)
    return {"share_id": share_id, "doc_id": data.doc_id, "shared_with": data.shared_with, "revoked": False}

@app.get("/access/{share_id}")
def access_doc(share_id: str):
    conn = get_db()
    share = conn.execute("SELECT * FROM shares WHERE share_id=?", (share_id,)).fetchone()
    if not share:
        conn.close()
        raise HTTPException(status_code=404, detail="Share link not found")
    if share["revoked"] == 1:
        conn.close()
        add_audit("ACCESS_DENIED_REVOKED", doc_id=share["doc_id"], share_id=share_id)
        raise HTTPException(status_code=403, detail="Access revoked by owner")
    doc = conn.execute("SELECT * FROM documents WHERE doc_id=?", (share["doc_id"],)).fetchone()
    conn.close()
    add_audit("ACCESS", doc_id=share["doc_id"], share_id=share_id, shared_with=share["shared_with"])
    return {"title": doc["title"], "content": doc["content"], "shared_with": share["shared_with"]}

@app.post("/revoke/{share_id}")
def revoke_doc(share_id: str):
    conn = get_db()
    share = conn.execute("SELECT * FROM shares WHERE share_id=?", (share_id,)).fetchone()
    if not share:
        conn.close()
        raise HTTPException(status_code=404, detail="Share link not found")
    conn.execute("UPDATE shares SET revoked=1 WHERE share_id=?", (share_id,))
    conn.commit()
    conn.close()
    add_audit("REVOKE", doc_id=share["doc_id"], share_id=share_id)
    return {"message": "Share revoked successfully", "share_id": share_id}

@app.get("/audit")
def get_audit():
    conn = get_db()
    rows = conn.execute("SELECT * FROM audit ORDER BY id").fetchall()
    conn.close()
    result = []
    for r in rows:
        result.append({
            "id": r["id"],
            "action": r["action"],
            "doc_id": r["doc_id"],
            "share_id": r["share_id"],
            "shared_with": r["shared_with"],
            "prev_hash": r["prev_hash"],
            "hash": r["hash"],
            "timestamp": r["timestamp"]
        })
    return result

@app.get("/verify")
def verify():
    conn = get_db()
    rows = conn.execute("SELECT * FROM audit ORDER BY id").fetchall()
    conn.close()
    prev = "GENESIS"
    verified = True
    for r in rows:
        data = f"{prev}{r['action']}{r['doc_id']}{r['share_id']}{r['shared_with']}{r['timestamp']}"
        calc = hashlib.sha256(data.encode()).hexdigest()
        if calc != r["hash"]:
            verified = False
            break
        prev = r["hash"]
    return {"verified": verified, "total_entries": len(rows)}
    if __name__ == "__main__":
        import os
        port = int(os.environ.get("PORT", 5000))
        app.run(host="0.0.0.0", port=port)
