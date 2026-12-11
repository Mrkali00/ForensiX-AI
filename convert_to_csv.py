"""Convert ordinary data (Excel, JSON, or plain-text log) into the CSV format ForensiX AI expects.

Usage:
    python convert_to_csv.py my_data.xlsx
    python convert_to_csv.py server.log
    python convert_to_csv.py events.json
Output: <name>_converted.csv in the same folder.
"""
import re
import sys
import json
from pathlib import Path
import pandas as pd

COLS = ["timestamp", "user", "event_type", "filename", "ip_address", "status"]
TS = r"(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})"
IP = r"(\d{1,3}(?:\.\d{1,3}){3})"


def from_text(path):
    rows = []
    for line in Path(path).read_text(errors="ignore").splitlines():
        m = re.search(TS, line)
        if not m:
            continue
        ip = re.search(IP, line)
        user = re.search(r"(?:user|username|for)[=: ]+(?:invalid user )?([\w.\-@]+)", line, re.I)
        low = line.lower()
        if "fail" in low or "denied" in low:
            ev, status = "login", "failed"
        elif "login" in low or "logon" in low or "accepted" in low:
            ev, status = "login", "success"
        elif "delete" in low or "removed" in low:
            ev, status = "file_delete", "success"
        elif "copy" in low or "download" in low:
            ev, status = "file_copy", "success"
        elif "logout" in low:
            ev, status = "logout", "success"
        else:
            ev, status = "other", ""
        fn = re.search(r"([\w\-]+\.(?:docx?|xlsx?|pdf|txt|csv|zip|sql|bak|key|pptx?))", line, re.I)
        rows.append({"timestamp": m.group(1).replace("T", " "), "user": user.group(1) if user else "",
                     "event_type": ev, "filename": fn.group(1) if fn else "",
                     "ip_address": ip.group(1) if ip else "", "status": status})
    return pd.DataFrame(rows, columns=COLS)


def convert(path):
    p = Path(path)
    ext = p.suffix.lower()
    if ext in (".xlsx", ".xls"):
        df = pd.read_excel(p)
    elif ext == ".json":
        obj = json.loads(p.read_text())
        if isinstance(obj, dict):
            obj = next((v for v in obj.values() if isinstance(v, list)), [obj])
        df = pd.json_normalize(obj)
    elif ext == ".csv":
        df = pd.read_csv(p)
    else:
        df = from_text(p)
    out = p.with_name(p.stem + "_converted.csv")
    df.to_csv(out, index=False)
    print(f"Saved {out}  ({len(df)} rows)")
    print("Columns:", ", ".join(df.columns))
    return out


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("Usage: python convert_to_csv.py <file>")
    convert(sys.argv[1])
