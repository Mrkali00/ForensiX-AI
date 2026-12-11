"""Creates sample evidence in several DIFFERENT file types to demonstrate the universal converter."""
import json
import sqlite3
import csv
from datetime import datetime
from pathlib import Path

OUT = Path(__file__).parent / "sample_data"
OUT.mkdir(exist_ok=True)

# 1) Linux auth.log style (no year, syslog timestamps) - brute force + success
with open(OUT / "auth.log", "w") as f:
    for i in range(8):
        f.write(f"Nov 12 03:1{i}:0{i} server sshd[2211]: Failed password for root from 203.0.113.77 port 4{i}22 ssh2\n")
    f.write("Nov 12 03:19:30 server sshd[2211]: Accepted password for root from 203.0.113.77 port 4999 ssh2\n")
    f.write("Nov 12 03:21:02 server sudo: root : TTY=pts/0 ; COMMAND=/bin/cat /etc/shadow\n")
    f.write("Nov 12 10:00:00 server sshd[3001]: Accepted publickey for alice from 10.0.0.11 port 5522 ssh2\n")

# 2) Apache access log
with open(OUT / "access.log", "w") as f:
    f.write('203.0.113.9 - - [12/Nov/2026:02:11:01 +0000] "GET /admin/login HTTP/1.1" 403 512\n')
    for i in range(6):
        f.write(f'203.0.113.9 - - [12/Nov/2026:02:11:{10+i:02d} +0000] "POST /admin/login HTTP/1.1" 401 210\n')
    f.write('203.0.113.9 - - [12/Nov/2026:02:12:30 +0000] "GET /backup/customer_db.sql HTTP/1.1" 200 884213\n')
    f.write('10.0.0.12 - - [12/Nov/2026:11:00:00 +0000] "GET /index.html HTTP/1.1" 200 1024\n')

# 3) Windows-style event XML
with open(OUT / "events.xml", "w") as f:
    f.write('<?xml version="1.0"?>\n<Events>\n')
    rows = [("2026-11-12T01:55:10Z", "frank", "4663", "C:\\Finance\\payroll_2026.xlsx", "10.0.0.16"),
            ("2026-11-12T01:56:02Z", "frank", "4663", "C:\\HR\\confidential_clients.csv", "10.0.0.16"),
            ("2026-11-12T01:58:40Z", "frank", "1102", "Security log was cleared", "10.0.0.16"),
            ("2026-11-12T09:30:00Z", "alice", "4624", "logon success", "10.0.0.11")]
    for t, u, eid, obj, ip in rows:
        f.write(f'  <Event><System><EventID>{eid}</EventID><TimeCreated SystemTime="{t}"/></System>'
                f'<EventData><Data Name="TargetUserName">{u}</Data><Data Name="Object">{obj}</Data>'
                f'<Data Name="Ip">{ip}</Data></EventData></Event>\n')
    f.write("</Events>\n")

# 4) JSON Lines
with open(OUT / "app_events.jsonl", "w") as f:
    for r in [{"ts": "2026-11-12 02:30:00", "msg": "user=frank copied passwd_backup.txt from 10.0.0.16"},
              {"ts": "2026-11-12 02:31:00", "msg": "user=frank copied id_rsa from 10.0.0.16"},
              {"ts": "2026-11-12 02:33:00", "msg": "user=frank USB device inserted"},
              {"ts": "2026-11-12 14:00:00", "msg": "user=bob opened budget.xlsx"}]:
        f.write(json.dumps(r) + "\n")

# 5) SQLite database
db = OUT / "app_logs.db"
db.unlink(missing_ok=True)
con = sqlite3.connect(db)
con.execute("CREATE TABLE audit(id INTEGER, happened_at TEXT, actor TEXT, action TEXT, target TEXT, source_ip TEXT)")
con.executemany("INSERT INTO audit VALUES (?,?,?,?,?,?)", [
    (1, "2026-11-12 03:05:00", "dave", "account_created", "svc_backup", "10.0.0.14"),
    (2, "2026-11-12 03:07:00", "dave", "privilege_escalation", "svc_backup", "10.0.0.14"),
    (3, "2026-11-12 12:00:00", "erin", "file_access", "report_q3.docx", "10.0.0.15")])
con.commit(); con.close()

# 6) Excel workbook (needs openpyxl)
try:
    import pandas as pd
    pd.DataFrame({"Time": ["2026-11-12 04:10:00", "2026-11-12 04:12:00", "2026-11-12 13:00:00"],
                  "Username": ["carol", "carol", "bob"], "Action": ["file_delete", "file_delete", "file_access"],
                  "File": ["salary_bands.xlsx", "hr_private.docx", "todo.txt"],
                  "IP": ["198.51.100.7", "198.51.100.7", "10.0.0.12"]}).to_excel(OUT / "hr_audit.xlsx", index=False)
except ImportError:
    print("openpyxl not installed - skipped hr_audit.xlsx")

# 7) Plain-text incident note with no usable structure (shows 'no timestamp' handling)
(OUT / "incident_notes.txt").write_text(
    "Analyst note: suspect copied payroll_2026.xlsx to a USB drive.\n"
    "Staging archive export_all.zip seen on workstation 10.0.0.16.\n")

print("Multi-format samples written to", OUT)
