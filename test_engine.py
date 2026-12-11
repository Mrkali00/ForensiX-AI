"""Quick self-test of detection, hashing, DB and report modules (no Streamlit needed)."""
from pathlib import Path
import db, engine, report

db.DB_PATH = Path("/tmp/test_forensics.db")
if db.DB_PATH.exists():
    db.DB_PATH.unlink()
db.init_db()

for name in ["system_activity_log.csv", "auth_events.json"]:
    p = Path("sample_data") / name
    data = p.read_bytes()
    df, notes, h = engine.analyse(name, data)
    flagged = df[df["score"] > 0]
    print(f"\n== {name}: {len(df)} records, {len(flagged)} flagged, sha256={h[:16]}…")
    print(df["risk"].value_counts().to_dict())
    print(flagged.sort_values("score", ascending=False)[["user", "event_type", "score", "risk"]].head(5).to_string())
    assert h == engine.sha256_file(p)
    eid = db.save_evidence(name, h, len(data), len(df), flagged)
    pdf = report.build_pdf("TEST-CASE", name, h, len(df), flagged.sort_values("score", ascending=False), notes)
    assert pdf[:4] == b"%PDF"
    Path(f"/tmp/{name}.pdf").write_bytes(pdf)
print("\nbaseline lookup:", db.get_hash_for("system_activity_log.csv")["sha256"][:16])
print("ALL TESTS PASSED")
