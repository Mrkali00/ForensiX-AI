"""Creates realistic sample evidence files containing planted attack scenarios."""
import json
import random
from datetime import datetime, timedelta
from pathlib import Path

random.seed(7)
OUT = Path(__file__).parent / "sample_data"
OUT.mkdir(exist_ok=True)

users = ["alice", "bob", "carol", "dave", "erin", "frank"]
ips = {"alice": "10.0.0.11", "bob": "10.0.0.12", "carol": "10.0.0.13",
       "dave": "10.0.0.14", "erin": "10.0.0.15", "frank": "10.0.0.16"}
normal_files = ["report_q3.docx", "budget.xlsx", "meeting_notes.txt", "design_v2.pptx",
                "readme.md", "invoice_204.pdf", "roadmap.docx", "todo.txt"]
base = datetime(2026, 11, 10, 9, 0, 0)
rows = []


def add(t, user, ev, f="", ip=None, status="success"):
    rows.append({"timestamp": t.strftime("%Y-%m-%d %H:%M:%S"), "user": user, "event_type": ev,
                 "filename": f, "ip_address": ip or ips.get(user, "10.0.0.99"), "status": status})


# normal working-hours noise
for _ in range(260):
    t = base + timedelta(minutes=random.randint(0, 60 * 8), days=random.randint(0, 2))
    u = random.choice(users)
    ev = random.choice(["login", "file_access", "file_create", "file_access", "logout"])
    f = random.choice(normal_files) if ev.startswith("file") else ""
    add(t, u, ev, f)

# Scenario 1: brute force on 'admin' from external IP, then success
t0 = base + timedelta(days=1, hours=14, minutes=3)
for i in range(9):
    add(t0 + timedelta(seconds=25 * i), "admin", "login", "", "203.0.113.45", "failed")
add(t0 + timedelta(seconds=260), "admin", "login", "", "203.0.113.45", "success")
add(t0 + timedelta(seconds=300), "admin", "privilege_escalation", "", "203.0.113.45")

# Scenario 2: insider data theft at 02:30 - sensitive files + archive + USB
t1 = base + timedelta(days=2, hours=-6, minutes=30)  # 03:30 next day
t1 = datetime(2026, 11, 12, 2, 30, 0)
add(t1, "frank", "login", "", "10.0.0.16")
for i, f in enumerate(["payroll_2026.xlsx", "confidential_clients.csv", "passwd_backup.txt",
                       "id_rsa", "financial_summary.xlsx", "secret_roadmap.docx",
                       "salary_bands.xlsx", "customer_db.sql", "hr_private.docx"]):
    add(t1 + timedelta(minutes=2 + i), "frank", "file_copy", f)
add(t1 + timedelta(minutes=14), "frank", "file_create", "export_all.zip")
add(t1 + timedelta(minutes=16), "frank", "usb_insert", "")
add(t1 + timedelta(minutes=20), "frank", "file_delete", "export_all.zip")
add(t1 + timedelta(minutes=22), "frank", "log_cleared", "")

# Scenario 3: account hopping across IPs
t2 = base + timedelta(days=1, hours=3)
for i, ip in enumerate(["198.51.100.7", "192.0.2.88", "203.0.113.9", "198.51.100.200", "10.0.0.13"]):
    add(t2 + timedelta(minutes=7 * i), "carol", "login", "", ip)

# Scenario 4: new account creation at odd hour
add(datetime(2026, 11, 11, 3, 12, 0), "dave", "account_created", "svc_backup", "10.0.0.14")

rows.sort(key=lambda r: r["timestamp"])
import csv
with open(OUT / "system_activity_log.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
    w.writeheader()
    w.writerows(rows)

# JSON variant with different field names to show alias mapping
jrows = [{"time": r["timestamp"], "username": r["user"], "action": r["event_type"],
          "file": r["filename"], "src_ip": r["ip_address"], "result": r["status"]} for r in rows[:120]]
with open(OUT / "auth_events.json", "w") as f:
    json.dump({"events": jrows}, f, indent=2)

print(f"Wrote {len(rows)} CSV records and {len(jrows)} JSON records to {OUT}")
