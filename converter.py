"""Universal evidence converter.

Accepts (almost) any evidence file and converts it to a forensic-schema CSV and JSON:
    timestamp, user, event_type, filename, ip_address, status, raw, source

Supported: CSV, TSV, JSON, JSONL/NDJSON, XLSX/XLS/ODS, XML (incl. Windows event XML), HTML,
TXT/LOG/syslog/Apache-style logs, DOCX, PDF (text), SQLite databases, ZIP archives,
and unknown/binary files (printable-strings extraction + metadata record).

The original bytes are never modified; callers should hash the ORIGINAL file for integrity.
"""
import io
import json
import re
import sqlite3
import tempfile
import zipfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime
from html.parser import HTMLParser
from pathlib import Path

import pandas as pd

import engine

STD = ["timestamp", "user", "event_type", "filename", "ip_address", "status", "raw", "source"]
MAX_ROWS = 200_000
MAX_ZIP_MEMBERS = 50


@dataclass
class Conversion:
    df: pd.DataFrame
    csv_bytes: bytes
    json_bytes: bytes
    detected: str
    mode: str                       # passthrough (already tabular) | parsed (structured from text) | mixed
    notes: list = field(default_factory=list)


# ------------------------------------------------------------------ text decoding
def decode_text(data: bytes) -> str:
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", errors="ignore")
    for enc in ("utf-8-sig", "utf-8"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            pass
    return data.decode("latin-1", errors="ignore")


def looks_like_text(data: bytes) -> bool:
    sample = data[:4096]
    if not sample:
        return True
    if sample[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return True
    printable = sum(1 for b in sample if b in (9, 10, 13) or 32 <= b < 127 or b >= 128)
    return b"\x00" not in sample and printable / len(sample) > 0.9


# ------------------------------------------------------------------ line parsing
MONTHS = "Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec"
TS_PATTERNS = [
    (re.compile(r"(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?"), "iso"),
    (re.compile(r"(\d{1,2})/(" + MONTHS + r")/(\d{4}):(\d{2}:\d{2}:\d{2})"), "apache"),
    (re.compile(r"(\d{1,2})[/-](\d{1,2})[/-](\d{4})[ T](\d{2}:\d{2}:\d{2})"), "dmy"),
    (re.compile(r"\b(" + MONTHS + r")\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})"), "syslog"),
]
IP_RE = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
FILE_RE = re.compile(r"([\w\-. ]*[\w\-]+\.(?:docx?|xlsx?|pdf|txt|csv|zip|rar|7z|tar|gz|sql|bak|key|pptx?|json|xml|log|conf|db|jpg|png|exe|dll|ps1|sh))\b", re.I)
PATH_RE = re.compile(r'"(?:GET|POST|PUT|DELETE|HEAD)\s+(\S+)\s+HTTP[^"]*"\s+(\d{3})')
CLF_RE = re.compile(r"^\S+\s+\S+\s+(\S+)\s+\[")   # Apache/Nginx common log format: ip ident authuser [time]
USER_RE = re.compile(r"(?:\buser(?:name)?|\bfor(?: invalid user)?|\baccount|\buid)[=:\s]+\"?([A-Za-z0-9_.\-@\\]{2,})", re.I)

EVENT_RULES = [  # (regex, event_type, status)  - first match wins
    (r"log(?:s)? (?:was |were )?cleared|audit log.*clear|clear(?:ed)? (?:the )?(?:event|audit|security) log", "log_cleared", "success"),
    (r"failed password|authentication fail|invalid user|login fail|logon fail|failed login|access denied|denied|bad password|failure", "login", "failed"),
    (r"accepted (?:password|publickey)|login success|logged in|logon success|session opened|successful login", "login", "success"),
    (r"logout|logged out|session closed|disconnected", "logout", "success"),
    (r"sudo|privilege|runas|su: |elevat", "privilege_escalation", "success"),
    (r"useradd|adduser|account created|new user|user created|net user .* /add", "account_created", "success"),
    (r"password chang|passwd changed", "password_change", "success"),
    (r"usb|removable (?:media|device)|mass storage", "usb_insert", "success"),
    (r"delet|removed|unlink|\brm\b|erase|wipe", "file_delete", "success"),
    (r"copy|copied|download|scp |exfil|upload|transfer", "file_copy", "success"),
    (r"creat(?:e|ed)|written|saved|new file", "file_create", "success"),
    (r"open|read|access|view", "file_access", "success"),
]
EVENT_RULES = [(re.compile(p, re.I), e, s) for p, e, s in EVENT_RULES]


def _find_ts(line, default_year):
    for rx, kind in TS_PATTERNS:
        m = rx.search(line)
        if not m:
            continue
        try:
            if kind == "iso":
                return datetime.strptime(f"{m.group(1)} {m.group(2)}", "%Y-%m-%d %H:%M:%S"), False
            if kind == "apache":
                return datetime.strptime(f"{m.group(1)} {m.group(2)} {m.group(3)} {m.group(4)}", "%d %b %Y %H:%M:%S"), False
            if kind == "dmy":
                d, mo, y, t = m.groups()
                return datetime.strptime(f"{int(d):02d}/{int(mo):02d}/{y} {t}", "%d/%m/%Y %H:%M:%S"), False
            if kind == "syslog":
                return datetime.strptime(f"{default_year} {m.group(1)} {m.group(2)} {m.group(3)}", "%Y %b %d %H:%M:%S"), True
        except ValueError:
            continue
    return None, False


def parse_line(line: str, default_year: int):
    """Return (record_dict, year_assumed) or (None, False) if the line has no timestamp."""
    ts, assumed = _find_ts(line, default_year)
    if ts is None:
        return None, False
    ip = IP_RE.search(line)
    user = USER_RE.search(line)
    ev, status, filename = "other", "", ""
    pm = PATH_RE.search(line)
    if pm:
        ev = "http_request"
        filename = pm.group(1)
        status = "success" if int(pm.group(2)) < 400 else "failed"
        if int(pm.group(2)) in (401, 403):
            ev = "login"
    else:
        for rx, e, s in EVENT_RULES:
            if rx.search(line):
                ev, status = e, s
                break
        fm = FILE_RE.search(line)
        if fm:
            filename = fm.group(1).strip()
    uname = user.group(1) if user else ""
    clf = CLF_RE.match(line)
    if clf and clf.group(1) != "-":
        uname = clf.group(1)
    return {"timestamp": ts.strftime("%Y-%m-%d %H:%M:%S"), "user": uname,
            "event_type": ev, "filename": filename, "ip_address": ip.group(1) if ip else "",
            "status": status, "raw": line.strip()[:500]}, assumed


def lines_to_df(lines, source, notes):
    year = datetime.now().year
    rows, assumed, nonblank = [], False, []
    for ln in lines:
        if not ln or not ln.strip():
            continue
        nonblank.append(ln)
        rec, a = parse_line(ln, year)
        if rec:
            rec["source"] = source
            rows.append(rec)
            assumed = assumed or a
    if assumed:
        notes.append(f"Log lines had no year; assumed {year} for timestamps (verify against original evidence)")
    if rows:
        skipped = len(nonblank) - len(rows)
        if skipped:
            notes.append(f"{skipped} line(s) without a recognisable timestamp were skipped")
        return pd.DataFrame(rows, columns=STD)
    # no timestamps anywhere: keep content as un-timestamped records (never invent times)
    notes.append("No timestamps found - records kept WITHOUT timestamps (none were invented)")
    out = []
    for ln in nonblank[:1000]:
        fm = FILE_RE.search(ln)
        ip = IP_RE.search(ln)
        out.append({"timestamp": "", "user": "", "event_type": "document_text",
                    "filename": fm.group(1).strip() if fm else "", "ip_address": ip.group(1) if ip else "",
                    "status": "", "raw": ln.strip()[:500], "source": source})
    if len(nonblank) > 1000:
        notes.append(f"Only the first 1000 of {len(nonblank)} text lines were kept")
    return pd.DataFrame(out, columns=STD)


# ------------------------------------------------------------------ tabular handling
def _alias_hits(columns):
    low = {str(c).lower().strip() for c in columns}
    return {k for k, opts in engine.ALIASES.items() if any(o in low for o in opts)}


def table_to_df(tbl: pd.DataFrame, source, notes):
    """If the table already has forensic columns keep it; otherwise parse each row as a text line."""
    hits = _alias_hits(tbl.columns)
    if "timestamp" in hits and len(hits) >= 2:
        low = {str(c).lower().strip(): c for c in tbl.columns}
        out = pd.DataFrame(index=tbl.index)
        for std in ("timestamp", "user", "event_type", "filename", "ip_address", "status"):
            col = next((low[o] for o in engine.ALIASES[std] if o in low), None)
            out[std] = tbl[col].astype(object).where(tbl[col].notna(), "") if col is not None else ""
        out["raw"] = [("; ".join(f"{k}={v}" for k, v in r.items() if pd.notna(v) and str(v) != ""))[:300]
                      for r in tbl.astype(object).to_dict("records")]
        out["source"] = source
        notes.append(f"Columns mapped to forensic schema ({source})") if len(notes) < 3 else None
        return out[STD], "passthrough"
    notes.append("Table has no standard forensic columns - each row was parsed as text to extract fields")
    def _cell(k, v):
        v = str(v)
        kl = str(k).lower()
        if ("user" in kl or "account" in kl or kl in ("uid", "actor", "who")) and "user=" not in v.lower():
            return f"user={v}"
        return v
    lines = [" ".join(_cell(k, v) for k, v in row.items() if pd.notna(v) and str(v) != "")
             for row in tbl.astype(object).to_dict("records")]
    return lines_to_df(lines, source, notes), "parsed"


# ------------------------------------------------------------------ format readers
def _xml_flatten(el, prefix="", out=None):
    out = {} if out is None else out
    tag = el.tag.split("}")[-1]
    name = el.attrib.get("Name") or el.attrib.get("name")
    key = f"{prefix}{name if name else tag}"
    for a, v in el.attrib.items():
        if a.split("}")[-1].lower() != "name":
            out[f"{key}_{a.split('}')[-1]}"] = v
    kids = list(el)
    if kids:
        for k in kids:
            _xml_flatten(k, key + "_", out)
    elif el.text and el.text.strip():
        k2, n = key, 2
        while k2 in out:
            k2, n = f"{key}_{n}", n + 1
        out[k2] = el.text.strip()
    return out


def read_xml(text):
    root = ET.fromstring(text.encode("utf-8", errors="ignore") if isinstance(text, str) else text)
    kids = list(root)
    tags = {k.tag for k in kids}
    records = [_xml_flatten(k) for k in kids] if kids and len(tags) <= 3 else [_xml_flatten(root)]
    return pd.DataFrame(records)


class _TableParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.rows, self.cur, self.cell, self.in_cell, self.text = [], None, [], False, []

    def handle_starttag(self, tag, a):
        if tag == "tr":
            self.cur = []
        elif tag in ("td", "th"):
            self.in_cell, self.cell = True, []

    def handle_endtag(self, tag):
        if tag in ("td", "th") and self.cur is not None:
            self.cur.append("".join(self.cell).strip())
            self.in_cell = False
        elif tag == "tr" and self.cur:
            self.rows.append(self.cur)
            self.cur = None
        elif tag in ("p", "div", "br", "li", "pre"):
            self.text.append("\n")

    def handle_data(self, d):
        if self.in_cell:
            self.cell.append(d)
        self.text.append(d)


def read_html(text):
    p = _TableParser()
    p.feed(text)
    if len(p.rows) >= 2:
        w = len(p.rows[0])
        return pd.DataFrame([r + [""] * (w - len(r)) if len(r) < w else r[:w] for r in p.rows[1:]], columns=p.rows[0]), None
    return None, "".join(p.text).splitlines()


def read_docx(data):
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        root = ET.fromstring(z.read("word/document.xml"))
    ns = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
    return ["".join(t.text or "" for t in p.iter(ns + "t")) for p in root.iter(ns + "p")]


def read_pptx(data):
    lines = []
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for n in sorted(x for x in z.namelist() if x.startswith("ppt/slides/slide") and x.endswith(".xml")):
            root = ET.fromstring(z.read(n))
            lines += ["".join(t.text or "" for t in p.iter("{http://schemas.openxmlformats.org/drawingml/2006/main}t"))
                      for p in root.iter("{http://schemas.openxmlformats.org/drawingml/2006/main}p")]
    return lines


def read_pdf(data):
    try:
        from pypdf import PdfReader
    except ImportError:
        raise ValueError("PDF support needs the 'pypdf' package: pip install pypdf")
    reader = PdfReader(io.BytesIO(data))
    lines = []
    for page in reader.pages:
        lines += (page.extract_text() or "").splitlines()
    return lines


def read_sqlite(data, source, notes):
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tf:
        tf.write(data)
        path = tf.name
    frames = []
    try:
        con = sqlite3.connect(path)
        tables = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
        for t in tables:
            tbl = pd.read_sql_query(f'SELECT * FROM "{t}" LIMIT 50000', con)
            if tbl.empty:
                continue
            df, _ = table_to_df(tbl, f"{source}:{t}", notes)
            frames.append(df)
        con.close()
    finally:
        Path(path).unlink(missing_ok=True)
    notes.append(f"SQLite database: {len(tables)} table(s) read")
    return frames


def strings_from_binary(data, minlen=6):
    return [m.decode("ascii", errors="ignore") for m in re.findall(rb"[\x20-\x7e]{%d,}" % minlen, data)]


# ------------------------------------------------------------------ core dispatcher
def _convert_core(name: str, data: bytes, notes: list, depth=0):
    """Return (DataFrame, detected_type, mode)."""
    ext = Path(name).suffix.lower()
    src = Path(name).name

    # --- magic-byte sniffing first (extension can lie) ---
    if data[:4] == b"%PDF":
        return lines_to_df(read_pdf(data), src, notes), "PDF document (text extracted)", "parsed"
    if data[:16].startswith(b"SQLite format 3"):
        frames = read_sqlite(data, src, notes)
        if not frames:
            raise ValueError("SQLite database contains no readable rows")
        df = pd.concat(frames, ignore_index=True)
        return df, "SQLite database", "parsed"
    if data[:8] == b"ElfFile\x00":
        notes.append("Windows .evtx detected: binary parsing not available, extracted readable strings instead "
                     "(for full fidelity export the log to CSV/XML from Event Viewer)")
        return lines_to_df(strings_from_binary(data), src, notes), "Windows EVTX (strings only)", "parsed"
    if data[:4] == b"PK\x03\x04":
        try:
            zf = zipfile.ZipFile(io.BytesIO(data))
            names = zf.namelist()
        except zipfile.BadZipFile:
            names = []
        if "word/document.xml" in names:
            return lines_to_df(read_docx(data), src, notes), "Word document (.docx)", "parsed"
        if any(n.startswith("xl/") for n in names):
            sheets = pd.read_excel(io.BytesIO(data), sheet_name=None, engine="openpyxl")
            frames = []
            for sn, tbl in sheets.items():
                if tbl.empty:
                    continue
                df, _ = table_to_df(tbl, f"{src}:{sn}", notes)
                frames.append(df)
            if not frames:
                raise ValueError("Excel workbook has no data")
            notes.append(f"Excel workbook: {len(sheets)} sheet(s) merged")
            return pd.concat(frames, ignore_index=True), "Excel workbook (.xlsx)", "mixed"
        if any(n.startswith("ppt/slides/") for n in names):
            return lines_to_df(read_pptx(data), src, notes), "PowerPoint (.pptx)", "parsed"
        if depth >= 1:
            raise ValueError("Nested archives are not expanded")
        frames = []
        members = [i for i in zf.infolist() if not i.is_dir()][:MAX_ZIP_MEMBERS]
        for info in members:
            if info.file_size > 25_000_000:
                notes.append(f"Skipped large archive member {info.filename}")
                continue
            sub_notes = []
            try:
                sub, _, _ = _convert_core(info.filename, zf.read(info), sub_notes, depth + 1)
                sub["source"] = f"{src}!{info.filename}"
                frames.append(sub)
            except Exception as e:
                notes.append(f"Archive member {info.filename} skipped ({e})")
        if not frames:
            raise ValueError("No convertible files inside the archive")
        notes.append(f"ZIP archive: {len(frames)} of {len(members)} member file(s) converted")
        return pd.concat(frames, ignore_index=True), "ZIP archive", "parsed"
    if data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        raise ValueError("Legacy Office (.xls/.doc) files: please re-save as .xlsx/.docx or CSV")

    # --- text-based formats ---
    if looks_like_text(data):
        text = decode_text(data)
        head = text.lstrip()[:200].lower()
        if ext in (".json", ".jsonl", ".ndjson") or head[:1] in ("{", "["):
            try:
                if ext in (".jsonl", ".ndjson") or ("\n{" in text and not text.lstrip().startswith("[")
                                                    and text.lstrip().startswith("{") and text.count("\n") > 0
                                                    and _is_jsonl(text)):
                    recs = [json.loads(l) for l in text.splitlines() if l.strip()]
                    df, mode = table_to_df(pd.json_normalize(recs), src, notes)
                    return df, "JSON Lines", mode
                obj = json.loads(text)
                if isinstance(obj, dict):
                    obj = next((v for v in obj.values() if isinstance(v, list)), [obj])
                df, mode = table_to_df(pd.json_normalize(obj), src, notes)
                return df, "JSON", mode
            except json.JSONDecodeError:
                notes.append("File looked like JSON but was invalid - treated as plain text")
        if ext in (".xml", ".evtx.xml") or head.startswith("<?xml") or head.startswith("<events") or head.startswith("<event"):
            try:
                df, mode = table_to_df(read_xml(text), src, notes)
                return df, "XML", mode
            except ET.ParseError:
                notes.append("XML was malformed - treated as plain text")
        if ext in (".html", ".htm") or head.startswith("<!doctype html") or head.startswith("<html"):
            tbl, lines = read_html(text)
            if tbl is not None:
                df, mode = table_to_df(tbl, src, notes)
                return df, "HTML table", mode
            return lines_to_df(lines, src, notes), "HTML page (text)", "parsed"
        if ext in (".csv", ".tsv", ".tab") or _looks_delimited(text):
            sep = "\t" if (ext in (".tsv", ".tab") or text.splitlines()[0].count("\t") > text.splitlines()[0].count(",")) else ","
            try:
                tbl = pd.read_csv(io.StringIO(text), sep=sep, engine="python", on_bad_lines="skip")
                if tbl.shape[1] >= 2:
                    df, mode = table_to_df(tbl, src, notes)
                    return df, ("TSV" if sep == "\t" else "CSV"), mode
            except Exception:
                notes.append("Delimited parse failed - treated as plain text")
        return lines_to_df(text.splitlines(), src, notes), "Plain-text log", "parsed"

    # --- unknown binary ---
    strs = strings_from_binary(data)
    notes.append(f"Unknown binary format: extracted {len(strs)} readable string(s)")
    df = lines_to_df(strs[:5000], src, notes) if strs else pd.DataFrame(columns=STD)
    if df.empty or (df["event_type"] == "document_text").all():
        meta = {"timestamp": "", "user": "", "event_type": "binary_artifact", "filename": src, "ip_address": "",
                "status": "", "raw": f"size={len(data)} bytes; magic={data[:8].hex()}", "source": src}
        df = pd.concat([pd.DataFrame([meta], columns=STD), df.head(200)], ignore_index=True)
    return df, "Binary file (strings + metadata)", "parsed"


def _is_jsonl(text):
    lines = [l for l in text.splitlines() if l.strip()]
    if len(lines) < 2:
        return False
    try:
        json.loads(lines[0]); json.loads(lines[1])
        return True
    except json.JSONDecodeError:
        return False


def _looks_delimited(text):
    lines = [l for l in text.splitlines()[:10] if l.strip()]
    if len(lines) < 2:
        return False
    for sep in (",", "\t"):
        counts = [l.count(sep) for l in lines]
        if counts[0] >= 2 and len(set(counts)) == 1:
            return True
    return False


# ------------------------------------------------------------------ public API
def convert_any(name: str, data: bytes) -> Conversion:
    notes = []
    if not data:
        raise ValueError("The file is empty.")
    df, detected, mode = _convert_core(name, data, notes)
    if df is None or df.empty:
        raise ValueError("No records could be extracted from this file.")
    if len(df) > MAX_ROWS:
        notes.append(f"Truncated to first {MAX_ROWS:,} of {len(df):,} rows")
        df = df.head(MAX_ROWS)
    df = df.reset_index(drop=True)
    csv_bytes = df.to_csv(index=False).encode("utf-8")
    json_bytes = json.dumps({"source_file": Path(name).name, "detected_type": detected,
                             "records": json.loads(df.to_json(orient="records", date_format="iso"))},
                            indent=2).encode("utf-8")
    return Conversion(df, csv_bytes, json_bytes, detected, mode, notes)
