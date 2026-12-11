"""SQLite storage: cases, evidence files (with hashes), flagged findings, audit log."""
import sqlite3
from datetime import datetime
from pathlib import Path

DB_PATH = Path(__file__).parent / "forensics.db"


def conn():
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    return c


def init_db():
    with conn() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS evidence (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                filename TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                size_bytes INTEGER,
                records INTEGER,
                flagged INTEGER,
                uploaded_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                evidence_id INTEGER NOT NULL,
                timestamp TEXT,
                user TEXT,
                event_type TEXT,
                filename TEXT,
                ip_address TEXT,
                risk TEXT,
                score INTEGER,
                reasons TEXT,
                FOREIGN KEY (evidence_id) REFERENCES evidence(id)
            );
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                at TEXT NOT NULL,
                action TEXT NOT NULL,
                detail TEXT
            );
            """
        )


def log(action, detail=""):
    with conn() as c:
        c.execute(
            "INSERT INTO audit_log(at, action, detail) VALUES (?,?,?)",
            (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), action, detail),
        )


def save_evidence(filename, sha256, size, records, flagged_df):
    with conn() as c:
        cur = c.execute(
            "INSERT INTO evidence(filename, sha256, size_bytes, records, flagged, uploaded_at) VALUES (?,?,?,?,?,?)",
            (filename, sha256, size, records, len(flagged_df),
             datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
        )
        eid = cur.lastrowid
        rows = [
            (eid, str(r.get("timestamp", "")), r.get("user", ""), r.get("event_type", ""),
             r.get("filename", ""), r.get("ip_address", ""), r["risk"], int(r["score"]), r["reasons"])
            for _, r in flagged_df.iterrows()
        ]
        c.executemany(
            "INSERT INTO findings(evidence_id, timestamp, user, event_type, filename, ip_address, risk, score, reasons) "
            "VALUES (?,?,?,?,?,?,?,?,?)", rows)
    log("EVIDENCE_INGESTED", f"{filename} sha256={sha256[:16]}… flagged={len(flagged_df)}")
    return eid


def list_evidence():
    with conn() as c:
        return [dict(r) for r in c.execute("SELECT * FROM evidence ORDER BY id DESC")]


def get_hash_for(filename):
    """Most recently recorded hash for a filename (baseline for integrity checks)."""
    with conn() as c:
        r = c.execute(
            "SELECT sha256, uploaded_at FROM evidence WHERE filename=? ORDER BY id DESC LIMIT 1",
            (filename,)).fetchone()
    return dict(r) if r else None


def get_findings(evidence_id):
    with conn() as c:
        return [dict(r) for r in c.execute(
            "SELECT * FROM findings WHERE evidence_id=? ORDER BY score DESC", (evidence_id,))]


def get_audit(limit=200):
    with conn() as c:
        return [dict(r) for r in c.execute(
            "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,))]
