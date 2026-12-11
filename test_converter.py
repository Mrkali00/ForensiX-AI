"""Tests the universal converter + detection pipeline on every sample format (no Streamlit needed)."""
import io, zipfile
from pathlib import Path
import converter, engine

files = sorted(p for p in Path("sample_data").iterdir() if p.is_file())

# extra synthetic cases: zip of mixed files, docx-like, renamed-extension, empty
buf = io.BytesIO()
with zipfile.ZipFile(buf, "w") as z:
    z.write("sample_data/auth.log", "auth.log")
    z.write("sample_data/events.xml", "events.xml")
extra = {"bundle.zip": buf.getvalue(),
         "mystery.dat": Path("sample_data/auth.log").read_bytes(),          # wrong extension
         "blob.bin": bytes(range(256)) * 4}
try:
    from docx import Document
    d = Document(); d.add_paragraph("2026-11-12 02:30:00 user=frank copied payroll_2026.xlsx from 10.0.0.16")
    b = io.BytesIO(); d.save(b); extra["note.docx"] = b.getvalue()
except ImportError:
    pass

ok = True
for name, data in [(p.name, p.read_bytes()) for p in files] + list(extra.items()):
    try:
        c = converter.convert_any(name, data)
        df, notes, h = engine.analyse(name + ".csv", c.csv_bytes, use_ml=False, original_hash=engine.sha256_bytes(data))
        fl = int((df.score > 0).sum())
        assert h == engine.sha256_bytes(data)
        assert c.json_bytes.startswith(b"{")
        print(f"OK   {name:26s} {c.detected:34s} rows={len(c.df):4d} flagged={fl:3d} mode={c.mode}")
    except Exception as e:
        ok = False
        print(f"FAIL {name:26s} {type(e).__name__}: {e}")

try:
    converter.convert_any("empty.txt", b"")
    ok = False; print("FAIL empty file should raise")
except ValueError as e:
    print("OK   empty file rejected:", e)
print("ALL CONVERTER TESTS PASSED" if ok else "SOME TESTS FAILED")
