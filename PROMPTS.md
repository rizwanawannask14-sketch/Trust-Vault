uvicorn main:app --reload -> Application startup complete
GET / -> {"message": "Trust Vault is running"}
POST /create -> 200, doc_id created
POST /share -> 200, share_id created, revoked: false
GET /access/{share_id} -> 200
POST /revoke/{share_id} -> "Share revoked successfully"
GET /access/{share_id} again -> 403 Access revoked by owner
GET /audit -> shows CREATE, SHARE, ACCESS, REVOKE
GET /verify -> {"verified": true}
