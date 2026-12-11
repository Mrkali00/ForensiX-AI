"""Creates sample evidence in MANY file formats using people's names from all over the world.
All names, IPs and events are fictional / randomly combined - no real individuals or incidents.
Output folder: sample_data/world/
"""
import csv, json, random, sqlite3, zipfile
from datetime import datetime, timedelta
from pathlib import Path

random.seed(2026)
OUT = Path(__file__).parent / "sample_data" / "world"
OUT.mkdir(parents=True, exist_ok=True)

# (username, country, internal IP)  - ASCII-safe usernames from every inhabited region
PEOPLE = [
    ("aarav.sharma", "India"), ("priya.nair", "India"), ("li.wei", "China"), ("chen.xiaoming", "China"),
    ("yuki.tanaka", "Japan"), ("min-jun.kim", "South Korea"), ("nguyen.van.an", "Vietnam"),
    ("siti.rahmah", "Indonesia"), ("tariq.rahman", "Bangladesh"), ("aigerim.nurlan", "Kazakhstan"),
    ("fatima.alzahra", "Saudi Arabia"), ("omar.farouk", "Egypt"), ("ahmet.yilmaz", "Turkey"),
    ("dmitri.volkov", "Russia"), ("elena.popescu", "Romania"), ("hana.novak", "Czechia"),
    ("anika.johansson", "Sweden"), ("sofia.rossi", "Italy"), ("pierre.dubois", "France"),
    ("hans.mueller", "Germany"), ("maria.garcia", "Spain"), ("james.smith", "United Kingdom"),
    ("aoife.murphy", "Ireland"), ("amara.okafor", "Nigeria"), ("kwame.mensah", "Ghana"),
    ("thabo.nkosi", "South Africa"), ("amina.diallo", "Senegal"), ("wanjiru.kamau", "Kenya"),
    ("carlos.mendoza", "Mexico"), ("lucia.silva", "Brazil"), ("mateo.fernandez", "Argentina"),
    ("camila.rojas", "Chile"), ("emily.tremblay", "Canada"), ("liam.walker", "United States"),
    ("mia.thompson", "Australia"), ("aroha.ngata", "New Zealand"), ("siosaia.tupou", "Tonga"),
    ("noor.haddad", "Jordan"), ("yael.cohen", "Israel"), ("sanjay.perera", "Sri Lanka"),
    ("tenzin.dorje", "Bhutan"), ("bolat.sarsen", "Mongolia"), ("kofi.annan.jr", "Ghana"),
    ("ingrid.hansen", "Norway"), ("ioannis.papadopoulos", "Greece"), ("zainab.bello", "Nigeria"),
]
ip = {}
for i, (u, c) in enumerate(PEOPLE):
    ip[u] = f"10.{20 + i // 250}.{i // 20}.{10 + i % 20}"
country = dict(PEOPLE)
users = [u for u, _ in PEOPLE]
FILES = ["report_q3.docx", "budget.xlsx", "meeting_notes.txt", "design_v2.pptx", "readme.md",
         "invoice_204.pdf", "roadmap.docx", "todo.txt", "slides_final.pptx", "timesheet.xlsx"]
SENSITIVE = ["payroll_2026.xlsx", "confidential_clients.csv", "passwd_backup.txt", "id_rsa",
             "financial_summary.xlsx", "secret_roadmap.docx", "salary_bands.xlsx", "customer_db.sql", "hr_private.docx"]
base = datetime(2026, 11, 16, 8, 0, 0)
rows = []


def add(t, u, ev, f="", src=None, status="success"):
    rows.append({"timestamp": t.strftime("%Y-%m-%d %H:%M:%S"), "user": u, "country": country.get(u, "Unknown"),
                 "event_type": ev, "filename": f, "ip_address": src or ip.get(u, "10.99.0.1"), "status": status})


# ---- normal working-hours activity for everyone ----
for _ in range(420):
    u = random.choice(users)
    t = base + timedelta(days=random.randint(0, 2), minutes=random.randint(30, 60 * 9))
    ev = random.choice(["login", "file_access", "file_create", "file_access", "logout"])
    add(t, u, ev, random.choice(FILES) if ev.startswith("file") else "")

n_noise = len(rows)
# ---- planted scenarios (so detections have something to find) ----
t0 = base + timedelta(days=1, hours=15, minutes=4)                      # 1. brute force then takeover
for i in range(9):
    add(t0 + timedelta(seconds=22 * i), "amara.okafor", "login", "", "198.51.100.23", "failed")
add(t0 + timedelta(seconds=240), "amara.okafor", "login", "", "198.51.100.23", "success")
add(t0 + timedelta(seconds=290), "amara.okafor", "privilege_escalation", "", "198.51.100.23")

t1 = datetime(2026, 11, 18, 2, 15, 0)                                    # 2. insider data theft at night
add(t1, "dmitri.volkov", "login")
for i, f in enumerate(SENSITIVE):
    add(t1 + timedelta(minutes=2 + i), "dmitri.volkov", "file_copy", f)
add(t1 + timedelta(minutes=14), "dmitri.volkov", "file_create", "export_all.zip")
add(t1 + timedelta(minutes=16), "dmitri.volkov", "usb_insert")
add(t1 + timedelta(minutes=19), "dmitri.volkov", "file_delete", "export_all.zip")
add(t1 + timedelta(minutes=21), "dmitri.volkov", "log_cleared")

t2 = base + timedelta(days=1, hours=2)                                   # 3. one account from many countries
for i, a in enumerate(["198.51.100.7", "192.0.2.88", "203.0.113.9", "198.51.100.200", "203.0.113.150"]):
    add(t2 + timedelta(minutes=6 * i), "yuki.tanaka", "login", "", a)

add(datetime(2026, 11, 17, 3, 20, 0), "carlos.mendoza", "account_created", "svc_backup")   # 4. odd-hour account creation
t3 = datetime(2026, 11, 17, 4, 5, 0)                                                         # 5. off-hours deletions
for i, f in enumerate(["salary_bands.xlsx", "hr_private.docx", "timesheet.xlsx"]):
    add(t3 + timedelta(minutes=i), "li.wei", "file_delete", f)

noise_rows = rows[:n_noise]
scen_rows = sorted(rows[n_noise:], key=lambda r: r["timestamp"])
rows.sort(key=lambda r: r["timestamp"])


def sub(n):
    """n records = ALL attack-scenario events + a random sample of normal activity (so every format shows detections)."""
    pick = scen_rows + random.sample(noise_rows, max(0, n - len(scen_rows)))
    return sorted(pick, key=lambda r: r["timestamp"])


print(f"{len(rows)} base events, {len(PEOPLE)} people from {len(set(country.values()))} countries")

# ============================ writers (one per format) ============================
def w_csv(path, data):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(data[0].keys())); w.writeheader(); w.writerows(data)

w_csv(OUT / "world_activity.csv", rows)                                                      # 1 CSV

with open(OUT / "world_activity.tsv", "w", encoding="utf-8") as f:                           # 2 TSV
    f.write("\t".join(rows[0].keys()) + "\n")
    for r in sub(150):
        f.write("\t".join(r.values()) + "\n")

alias = lambda r: {"time": r["timestamp"], "username": r["user"], "action": r["event_type"],
                   "file": r["filename"], "src_ip": r["ip_address"], "result": r["status"], "country": r["country"]}
(OUT / "world_events.json").write_text(json.dumps({"events": [alias(r) for r in sub(200)]}, indent=2), encoding="utf-8")   # 3 JSON
with open(OUT / "world_events.jsonl", "w", encoding="utf-8") as f:                           # 4 JSON Lines
    for r in sub(150):
        f.write(json.dumps({"ts": r["timestamp"], "msg": f"user={r['user']} {r['event_type']} {r['filename']} from {r['ip_address']} ({r['country']})"}) + "\n")

with open(OUT / "world_security.xml", "w", encoding="utf-8") as f:                           # 5 Windows-style event XML
    f.write('<?xml version="1.0"?>\n<Events>\n')
    for r in sub(120):
        f.write(f'  <Event><System><TimeCreated SystemTime="{r["timestamp"].replace(" ", "T")}Z"/></System>'
                f'<EventData><Data Name="TargetUserName">{r["user"]}</Data><Data Name="Action">{r["event_type"]}</Data>'
                f'<Data Name="Object">{r["filename"]}</Data><Data Name="IpAddress">{r["ip_address"]}</Data></EventData></Event>\n')
    f.write("</Events>\n")

try:                                                                                          # 6 Excel
    import pandas as pd
    pd.DataFrame(sub(250)).rename(columns={"timestamp": "Time", "user": "Username", "event_type": "Action",
                 "filename": "File", "ip_address": "IP", "status": "Result", "country": "Country"}).to_excel(OUT / "world_audit.xlsx", index=False)
except ImportError:
    print("openpyxl missing - skipped world_audit.xlsx")

with open(OUT / "world_auth.log", "w", encoding="utf-8") as f:                               # 7 Linux syslog
    for r in sub(150):
        t = datetime.strptime(r["timestamp"], "%Y-%m-%d %H:%M:%S").strftime("%b %d %H:%M:%S")
        if r["event_type"] == "login" and r["status"] == "failed":
            f.write(f"{t} srv sshd[2211]: Failed password for {r['user']} from {r['ip_address']} port 4022 ssh2\n")
        elif r["event_type"] == "login":
            f.write(f"{t} srv sshd[2211]: Accepted password for {r['user']} from {r['ip_address']} port 5522 ssh2\n")
        elif r["event_type"] == "privilege_escalation":
            f.write(f"{t} srv sudo: {r['user']} : TTY=pts/0 ; COMMAND=/bin/cat /etc/shadow\n")
        else:
            f.write(f"{t} srv app[900]: user={r['user']} {r['event_type']} {r['filename']} from {r['ip_address']}\n")

with open(OUT / "world_access.log", "w", encoding="utf-8") as f:                             # 8 Apache access log
    for r in sub(150):
        t = datetime.strptime(r["timestamp"], "%Y-%m-%d %H:%M:%S").strftime("%d/%b/%Y:%H:%M:%S +0000")
        bad = r["status"] == "failed"
        f.write(f'{r["ip_address"]} - {r["user"]} [{t}] "{"POST" if bad else "GET"} /{r["filename"] or "index.html"} HTTP/1.1" {401 if bad else 200} 512\n')

db = OUT / "world_audit.db"; db.unlink(missing_ok=True)                                      # 9 SQLite
con = sqlite3.connect(db)
con.execute("CREATE TABLE audit(id INTEGER PRIMARY KEY, happened_at TEXT, actor TEXT, action TEXT, target TEXT, source_ip TEXT, country TEXT)")
con.executemany("INSERT INTO audit(happened_at,actor,action,target,source_ip,country) VALUES (?,?,?,?,?,?)",
                [(r["timestamp"], r["user"], r["event_type"], r["filename"], r["ip_address"], r["country"]) for r in sub(200)])
con.commit(); con.close()

with open(OUT / "world_report.html", "w", encoding="utf-8") as f:                            # 10 HTML table
    f.write("<html><body><h1>SOC export</h1><table><tr><th>Time</th><th>User</th><th>Event</th><th>File</th><th>IP</th><th>Country</th></tr>\n")
    for r in sub(100):
        f.write(f"<tr><td>{r['timestamp']}</td><td>{r['user']}</td><td>{r['event_type']}</td><td>{r['filename']}</td><td>{r['ip_address']}</td><td>{r['country']}</td></tr>\n")
    f.write("</table></body></html>\n")

key = scen_rows
(OUT / "world_incident_notes.txt").write_text(                                               # 11 TXT incident notes
    "\n".join(f"{r['timestamp']} user={r['user']} ({r['country']}) {r['event_type']} {r['filename']} from {r['ip_address']}" for r in key[:60]) + "\n", encoding="utf-8")

try:                                                                                          # 12 PDF report (ReportLab)
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen import canvas
    c = canvas.Canvas(str(OUT / "world_incident_report.pdf"), pagesize=A4); y = 800
    c.setFont("Courier", 8); c.drawString(40, y, "INCIDENT REPORT - key events"); y -= 16
    for r in key[:55]:
        c.drawString(40, y, f"{r['timestamp']} user={r['user']} {r['event_type']} {r['filename']} from {r['ip_address']}"); y -= 12
    c.save()
except ImportError:
    print("reportlab missing - skipped PDF")

try:                                                                                          # 13 DOCX (python-docx, optional)
    from docx import Document
    d = Document(); d.add_heading("Investigator notes", 1)
    for r in key[:40]:
        d.add_paragraph(f"{r['timestamp']} user={r['user']} {r['event_type']} {r['filename']} from {r['ip_address']}")
    d.save(OUT / "world_investigator_notes.docx")
except ImportError:
    print("python-docx not installed - skipped DOCX (optional)")

with zipfile.ZipFile(OUT / "world_evidence_bundle.zip", "w") as z:                           # 14 ZIP of mixed files
    for n in ("world_auth.log", "world_security.xml", "world_events.jsonl"):
        z.write(OUT / n, n)

print("Written to", OUT)
for p in sorted(OUT.iterdir()):
    print(f"  {p.name:34s} {p.stat().st_size:>8,} bytes")
