"""AI-Assisted Digital Forensics System - Streamlit front end.
Run:  streamlit run app.py
"""
from datetime import datetime
from pathlib import Path

import pandas as pd
import streamlit as st

import converter
import db
import engine
import report

st.set_page_config(page_title="ForensiX AI | Digital Forensics Workbench", page_icon="🛡️",
                   layout="wide", initial_sidebar_state="expanded")
db.init_db()
SAMPLE_DIR = Path(__file__).parent / "sample_data"

# ============================== THEME / CSS =======================================
CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600;800&family=Rajdhani:wght@500;600;700&display=swap');
:root{--bg:#070b14;--panel:#0d1424;--panel2:#111b30;--line:#1c2b4a;--cyan:#00e5ff;--green:#39ff88;
--red:#ff3b5c;--amber:#ffb020;--teal:#2ee6c5;--muted:#7d8fab;--text:#d6e2f0;}
html, body, [class*="css"]{font-family:'JetBrains Mono',monospace;}
.stApp{background:radial-gradient(1200px 600px at 85% -10%,#0f2a4d33,transparent),
 radial-gradient(900px 500px at -10% 110%,#00e5ff10,transparent),var(--bg);}
.stApp:before{content:"";position:fixed;inset:0;pointer-events:none;z-index:0;
 background-image:linear-gradient(var(--line) 1px,transparent 1px),linear-gradient(90deg,var(--line) 1px,transparent 1px);
 background-size:48px 48px;opacity:.13;}
#MainMenu,footer{visibility:hidden;}
header[data-testid="stHeader"]{background:transparent;}
section[data-testid="stSidebar"]{background:linear-gradient(180deg,#0a1222,#070b14);border-right:1px solid var(--line);}
h1,h2,h3,h4{font-family:'Rajdhani',sans-serif!important;letter-spacing:.06em;text-transform:uppercase;}
h2{color:var(--cyan)!important;border-left:4px solid var(--cyan);padding-left:12px;}
.hero{position:relative;overflow:hidden;border:1px solid var(--line);border-radius:14px;padding:26px 30px;
 background:linear-gradient(120deg,#0d1b33,#0a1426 60%,#0b2a3a);box-shadow:0 0 40px #00e5ff14 inset,0 8px 30px #0008;margin-bottom:18px;}
.hero:after{content:"";position:absolute;left:0;right:0;height:80px;top:-80px;
 background:linear-gradient(180deg,transparent,#00e5ff22,transparent);animation:scan 4.5s linear infinite;}
@keyframes scan{to{top:110%;}}
.hero .tag{color:var(--green);font-size:12px;letter-spacing:.3em;}
.hero h1{margin:4px 0 4px;font-size:42px;color:#fff;text-shadow:0 0 18px #00e5ff77;}
.hero h1 span{color:var(--cyan);}
.hero p{color:var(--muted);margin:0;font-size:13px;}
.pulse{display:inline-block;width:9px;height:9px;border-radius:50%;background:var(--green);
 box-shadow:0 0 10px var(--green);animation:pl 1.6s infinite;margin-right:8px;}
@keyframes pl{50%{opacity:.25;}}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:14px;margin:6px 0 18px;}
.card{background:linear-gradient(160deg,var(--panel2),var(--panel));border:1px solid var(--line);border-radius:12px;
 padding:16px 18px;position:relative;overflow:hidden;transition:.25s;}
.card:hover{transform:translateY(-3px);border-color:var(--cyan);box-shadow:0 6px 24px #00e5ff22;}
.card:before{content:"";position:absolute;left:0;top:0;bottom:0;width:3px;background:var(--accent,var(--cyan));}
.card .k{color:var(--muted);font-size:11px;letter-spacing:.18em;text-transform:uppercase;}
.card .v{font-family:'Rajdhani',sans-serif;font-size:38px;font-weight:700;color:var(--accent,var(--cyan));line-height:1.1;
 text-shadow:0 0 14px var(--accent,var(--cyan))55;}
.card .s{color:var(--muted);font-size:11px;}
.badge{display:inline-block;padding:2px 10px;border-radius:20px;font-size:11px;font-weight:800;letter-spacing:.1em;}
.b-High{background:#ff3b5c22;color:#ff6f87;border:1px solid #ff3b5c;}
.b-Medium{background:#ffb02022;color:#ffc65c;border:1px solid #ffb020;}
.b-Low{background:#2ee6c522;color:#5cf0d6;border:1px solid #2ee6c5;}
.b-Info{background:#7d8fab22;color:#9fb0c9;border:1px solid #7d8fab;}
.term{background:#02060d;border:1px solid var(--line);border-radius:10px;padding:14px 16px;color:var(--green);
 font-size:12.5px;line-height:1.7;word-break:break-all;box-shadow:inset 0 0 24px #39ff8810;}
.term .p{color:var(--cyan);}.term .d{color:var(--muted);}
.finding{color:var(--text);background:var(--panel);border:1px solid var(--line);border-left:4px solid var(--c);border-radius:10px;
 padding:12px 16px;margin-bottom:10px;}
.finding .top{display:flex;gap:10px;align-items:center;flex-wrap:wrap;color:var(--muted);font-size:12px;}
.finding .why{color:var(--text);font-size:12.5px;margin-top:6px;}
.finding .why li{margin-left:16px;}
.scorebar{height:6px;background:#1a2540;border-radius:4px;margin-top:8px;overflow:hidden;}
.scorebar i{display:block;height:100%;background:linear-gradient(90deg,var(--cyan),var(--c));}
.chain{color:var(--text);border-left:2px dashed var(--line);margin-left:8px;padding-left:18px;}
.chain .node{position:relative;margin-bottom:14px;font-size:12.5px;}
.chain .node:before{content:"";position:absolute;left:-26px;top:3px;width:12px;height:12px;border-radius:50%;
 background:var(--cyan);box-shadow:0 0 10px var(--cyan);}
.chain .t{color:var(--muted);font-size:11px;}
.verdict{border-radius:12px;padding:20px 24px;font-family:'Rajdhani',sans-serif;font-size:26px;font-weight:700;letter-spacing:.08em;}
.v-ok{background:#39ff8812;border:1px solid var(--green);color:var(--green);box-shadow:0 0 30px #39ff8822;}
.v-bad{background:#ff3b5c12;border:1px solid var(--red);color:var(--red);box-shadow:0 0 30px #ff3b5c33;animation:pl 1.2s 3;}
.v-new{background:#00e5ff10;border:1px solid var(--cyan);color:var(--cyan);}
.note{color:var(--muted);font-size:11.5px;border:1px dashed var(--line);border-radius:8px;padding:8px 12px;}
.stButton>button,.stDownloadButton>button{background:linear-gradient(135deg,#00e5ff22,#00e5ff0a);color:var(--cyan);
 border:1px solid var(--cyan);border-radius:8px;font-family:'JetBrains Mono',monospace;letter-spacing:.08em;transition:.2s;}
.stButton>button:hover,.stDownloadButton>button:hover{background:var(--cyan);color:#001018;box-shadow:0 0 20px #00e5ff77;}
div[data-testid="stFileUploader"] section{background:#0a1222;border:2px dashed var(--cyan);border-radius:12px;}
.stTabs [data-baseweb="tab"]{font-family:'Rajdhani',sans-serif;letter-spacing:.1em;font-size:16px;}
.brand{font-family:'Rajdhani',sans-serif;font-size:26px;font-weight:700;color:#fff;letter-spacing:.1em;}
.brand span{color:var(--cyan);}
.side-sub{color:var(--muted);font-size:10.5px;letter-spacing:.25em;margin-bottom:14px;}

.cards{grid-template-columns:repeat(auto-fit,minmax(150px,1fr))!important;}
h3{color:#9fd8ff!important;font-size:19px!important;margin-top:10px!important;}
h3:before{content:"▍";color:var(--cyan);margin-right:8px;text-shadow:0 0 10px var(--cyan);}
section[data-testid="stSidebar"] div[role="radiogroup"]{gap:6px;}
section[data-testid="stSidebar"] div[role="radiogroup"] > label{background:#0d1424;border:1px solid var(--line);
 border-radius:8px;padding:9px 12px;width:100%;transition:.2s;cursor:pointer;}
section[data-testid="stSidebar"] div[role="radiogroup"] > label:hover{border-color:var(--cyan);background:#11213b;
 box-shadow:0 0 14px #00e5ff25;transform:translateX(3px);}
section[data-testid="stSidebar"] div[role="radiogroup"] > label:has(input:checked){background:linear-gradient(90deg,#00e5ff2a,#0d1424);
 border-color:var(--cyan);box-shadow:0 0 16px #00e5ff33;}
section[data-testid="stSidebar"] div[role="radiogroup"] > label > div:first-child{display:none;}
section[data-testid="stSidebar"] div[role="radiogroup"] label p{font-family:'Rajdhani',sans-serif;font-size:16px;letter-spacing:.08em;margin:0;}
div[data-testid="stDataFrame"]{border:1px solid var(--line);border-radius:10px;overflow:hidden;box-shadow:0 0 22px #00e5ff0d;}
div[data-testid="stExpander"],div[data-testid="stStatusWidget"]{border-color:var(--line)!important;}
::-webkit-scrollbar{width:9px;height:9px;}::-webkit-scrollbar-thumb{background:#1c2b4a;border-radius:6px;}
::-webkit-scrollbar-thumb:hover{background:var(--cyan);}
</style>
"""
st.markdown(CSS, unsafe_allow_html=True)

COLORS = {"High": "#ff3b5c", "Medium": "#ffb020", "Low": "#2ee6c5", "Info": "#7d8fab"}


# ============================== helpers ===========================================
def card(label, value, sub="", accent="#00e5ff", size=38):
    return (f'<div class="card" style="--accent:{accent}"><div class="k">{label}</div>'
            f'<div class="v" style="font-size:{size}px">{value}</div><div class="s">{sub}</div></div>')


def badge(risk):
    return f'<span class="badge b-{risk}">{risk.upper()}</span>'


def hero(title_a, title_b, sub, tag="FORENSIC WORKBENCH // v1.0"):
    st.markdown(f'<div class="hero"><div class="tag"><span class="pulse"></span>{tag}</div>'
                f'<h1>{title_a}<span>{title_b}</span></h1><p>{sub}</p></div>', unsafe_allow_html=True)


def ss():
    s = st.session_state
    s.setdefault("df", None)
    s.setdefault("notes", [])
    s.setdefault("hash", "")
    s.setdefault("fname", "")
    s.setdefault("fsize", 0)
    s.setdefault("conv", None)
    s.setdefault("case", "CASE-" + datetime.now().strftime("%Y%m%d-001"))
    s.setdefault("investigator", "Investigator")
    return s


def run_analysis(name, data, use_ml):
    """Convert ANY evidence file to the forensic schema, then analyse it.
    The hash stored is that of the ORIGINAL file; the converted copy is hashed separately in the audit log."""
    s = ss()
    with st.status("Running forensic pipeline…", expanded=True) as status:
        st.write("🔐 Computing SHA-256 of the original file…")
        orig_hash = engine.sha256_bytes(data)
        st.write("📂 Reading evidence file…")
        conv = converter.convert_any(name, data)
        st.write(f"   ↳ {conv.detected} · {len(conv.df):,} records")
        st.write("🧹 Normalising schema & cleaning records…")
        df, notes, h = engine.analyse(name + ".csv", conv.csv_bytes, use_ml=use_ml, original_hash=orig_hash)
        st.write("🧠 Applying rule engine" + (" + Isolation Forest ML layer…" if use_ml else "…"))
        flagged = df[df["score"] > 0].sort_values("score", ascending=False)
        st.write("💾 Writing findings to evidence database…")
        db.save_evidence(name, h, len(data), len(df), flagged)
        db.log("CONVERTED", f"{name} ({conv.detected}) -> csv sha256={engine.sha256_bytes(conv.csv_bytes)[:16]}… rows={len(conv.df)}")
        status.update(label="Analysis complete", state="complete")
    s.df, s.notes, s.hash, s.fname, s.fsize = df, conv.notes + notes, h, name, len(data)
    s.conv = conv


def need_data():
    if ss().df is None:
        st.markdown('<div class="note">⚠ No evidence loaded yet. Go to <b>Evidence Intake</b> and upload an evidence file '
                    'to begin the investigation.</div>', unsafe_allow_html=True)
        return True
    return False


# ============================== SIDEBAR ===========================================
s = ss()
with st.sidebar:
    st.markdown('<div class="brand">🛡️ FORENSI<span>X</span> AI</div>'
                '<div class="side-sub">DIGITAL FORENSICS WORKBENCH</div>', unsafe_allow_html=True)
    page = st.radio("NAVIGATION", ["📊 Command Center", "📥 Evidence Intake", "🔎 Evidence Explorer",
                                   "🚨 Threat Findings", "⏱️ Event Timeline", "🧬 Integrity Lab",
                                   "📄 Reports", "🗄️ Case Files & Audit"], label_visibility="collapsed")
    st.markdown("---")
    s.case = st.text_input("Case ID", s.case)
    s.investigator = st.text_input("Investigator", s.investigator)
    if s.df is not None:
        st.markdown(f'<div class="note">ACTIVE EVIDENCE<br><b style="color:#00e5ff">{s.fname}</b><br>'
                    f'{len(s.df)} records<br>SHA-256 {s.hash[:12]}…</div>', unsafe_allow_html=True)
    st.markdown('<div class="note" style="margin-top:12px">Flags are triage labels, not proof. '
                'Human verification required.</div>', unsafe_allow_html=True)

df = s.df
flagged = df[df["score"] > 0].sort_values("score", ascending=False) if df is not None else None

# ============================== PAGES =============================================
# ---------- Command Center -------------------------------------------------------
if page.startswith("📊"):
    hero("COMMAND ", "CENTER", "Real-time overview of the evidence under investigation")
    if not need_data():
        hi = int((df["risk"] == "High").sum())
        me = int((df["risk"] == "Medium").sum())
        lo = int((df["risk"] == "Low").sum())
        st.markdown('<div class="cards">' +
                    card("Total Records", f"{len(df):,}", s.fname, "#00e5ff") +
                    card("Flagged", f"{len(flagged)}", f"{len(flagged)/len(df)*100:.1f}% of evidence", "#ffb020") +
                    card("High Risk", hi, "needs immediate review", "#ff3b5c") +
                    card("Medium Risk", me, "review recommended", "#ffb020") +
                    card("Low Risk", lo, "informational", "#2ee6c5") +
                    card("Unique Users", df["user"].replace("", pd.NA).nunique(), "distinct accounts", "#39ff88") +
                    '</div>', unsafe_allow_html=True)

        c1, c2 = st.columns([1, 1])
        with c1:
            st.markdown("### Risk distribution")
            rc = df["risk"].value_counts().reindex(["High", "Medium", "Low", "Info"]).fillna(0)
            st.bar_chart(rc, color="#00e5ff")
        with c2:
            st.markdown("### Event types")
            st.bar_chart(df["event_type"].value_counts().head(10), color="#39ff88")
        c3, c4 = st.columns([1.4, 1])
        with c3:
            st.markdown("### Activity over time (flagged vs total)")
            t = df.dropna(subset=["timestamp"]).copy()
            t["hour"] = t["timestamp"].dt.floor("h")
            tl = pd.DataFrame({"All events": t.groupby("hour").size(),
                               "Flagged": t[t["score"] > 0].groupby("hour").size()}).fillna(0)
            st.area_chart(tl, color=["#00e5ff", "#ff3b5c"])
        with c4:
            st.markdown("### Top suspicious users")
            top = (flagged.groupby("user")["score"].agg(["count", "max"]).rename(
                columns={"count": "flags", "max": "peak score"}).sort_values("peak score", ascending=False).head(8))
            st.dataframe(top.drop(index="", errors="ignore"), use_container_width=True)
        st.markdown("### 🔥 Priority alerts")
        for _, r in flagged.head(4).iterrows():
            col = COLORS[r["risk"]]
            why = "".join(f"<li>{x}</li>" for x in r["reasons"].split(" | "))
            st.markdown(f'<div class="finding" style="--c:{col}"><div class="top">{badge(r["risk"])}'
                        f'<b style="color:#fff">{r["user"] or "unknown"}</b> · {r["event_type"]} · {r["filename"] or "-"} · '
                        f'{r["ip_address"] or "-"} · {str(r["timestamp"])[:19]}</div>'
                        f'<div class="scorebar" style="--c:{col}"><i style="width:{r["score"]}%"></i></div>'
                        f'<div class="why"><ul>{why}</ul></div></div>', unsafe_allow_html=True)

# ---------- Evidence Intake ------------------------------------------------------
elif page.startswith("📥"):
    hero("EVIDENCE ", "INTAKE", "Acquire, fingerprint and analyse digital evidence files")
    c1, c2 = st.columns([1.3, 1])
    with c1:
        up = st.file_uploader("Upload evidence file (CSV, JSON, XLSX, XML, LOG, TXT, DOCX, PDF, DB, ZIP…)")
        use_ml = st.toggle("Enable ML anomaly layer (Isolation Forest)", value=True)
        if up is not None:
            data = up.getvalue()
            st.markdown('<div class="term"><span class="p">$</span> sha256sum ' + up.name +
                        f'<br>{engine.sha256_bytes(data)}<br><span class="d">size: {len(data):,} bytes</span></div>',
                        unsafe_allow_html=True)
            prev = db.get_hash_for(up.name)
            if prev:
                same = prev["sha256"] == engine.sha256_bytes(data)
                st.markdown(f'<div class="note">Previously ingested on {prev["uploaded_at"]} — '
                            f'{"hash MATCHES the recorded baseline ✔" if same else "⚠ hash DIFFERS from recorded baseline"}</div>',
                            unsafe_allow_html=True)
            if st.button("🔬 ANALYSE EVIDENCE", use_container_width=True):
                try:
                    run_analysis(up.name, data, use_ml)
                    st.success("Analysis complete — open Command Center or Threat Findings.")
                except Exception as e:
                    st.error(f"Could not process file: {e}")
            if s.conv is not None and s.fname == up.name:
                d1, d2 = st.columns(2)
                d1.download_button("⬇ Converted CSV", s.conv.csv_bytes, up.name + "_converted.csv", "text/csv", use_container_width=True)
                d2.download_button("⬇ Converted JSON", s.conv.json_bytes, up.name + "_converted.json", "application/json", use_container_width=True)
    with c2:
        st.markdown("### Pipeline")
        st.markdown('<div class="chain">'
                    '<div class="node"><b>1 · Acquire</b><div class="t">Upload any file, hash original with SHA-256</div></div>'
                    '<div class="node"><b>2 · Read</b><div class="t">File type detected, records standardised</div></div>'
                    '<div class="node"><b>3 · Detect</b><div class="t">8 rule detectors + Isolation Forest</div></div>'
                    '<div class="node"><b>4 · Classify</b><div class="t">Score 0–100 → Low / Medium / High</div></div>'
                    '<div class="node"><b>5 · Report</b><div class="t">Explainable findings, PDF/CSV export</div></div>'
                    '</div>', unsafe_allow_html=True)
        st.markdown('<div class="note">The evidence file is read as-is and its original SHA-256 hash is recorded. The file is never modified.</div>', unsafe_allow_html=True)
    if df is not None:
        st.markdown("### Preprocessing log")
        for n in s.notes or ["No issues found in input structure."]:
            st.markdown(f"- `{n}`")
        st.markdown("### Data preview")
        st.dataframe(df.drop(columns=["row_id"]).head(50), use_container_width=True, height=300)

# ---------- Evidence Explorer ----------------------------------------------------
elif page.startswith("🔎"):
    hero("EVIDENCE ", "EXPLORER", "Search and filter every record by time, user, event, file, IP and risk")
    if not need_data():
        f1, f2, f3, f4 = st.columns(4)
        users = sorted([u for u in df["user"].unique() if u])
        evs = sorted([e for e in df["event_type"].unique() if e])
        sel_u = f1.multiselect("User", users)
        sel_e = f2.multiselect("Event type", evs)
        sel_r = f3.multiselect("Risk level", ["High", "Medium", "Low", "Info"])
        q = f4.text_input("Keyword (file / IP / reason)")
        valid = df["timestamp"].dropna()
        d1, d2 = st.columns(2)
        dr = None
        if len(valid):
            dr = d1.date_input("Date range", (valid.min().date(), valid.max().date()))
        only_flag = d2.checkbox("Flagged records only", value=False)
        v = df.copy()
        if sel_u: v = v[v["user"].isin(sel_u)]
        if sel_e: v = v[v["event_type"].isin(sel_e)]
        if sel_r: v = v[v["risk"].isin(sel_r)]
        if only_flag: v = v[v["score"] > 0]
        if q:
            ql = q.lower()
            m = (v["filename"].str.lower().str.contains(ql) | v["ip_address"].str.lower().str.contains(ql)
                 | v["reasons"].str.lower().str.contains(ql) | v["user"].str.lower().str.contains(ql))
            v = v[m]
        if dr is not None and isinstance(dr, tuple) and len(dr) == 2:
            v = v[(v["timestamp"].dt.date >= dr[0]) & (v["timestamp"].dt.date <= dr[1]) | v["timestamp"].isna()]
        st.markdown(f'<div class="note">{len(v)} of {len(df)} records match</div>', unsafe_allow_html=True)
        show = v[["timestamp", "user", "event_type", "filename", "ip_address", "status", "risk", "score", "reasons"]]
        st.dataframe(show, use_container_width=True, height=480)
        st.download_button("⬇ Export filtered view (CSV)", show.to_csv(index=False).encode(),
                           "filtered_evidence.csv", "text/csv")

# ---------- Threat Findings ------------------------------------------------------
elif page.startswith("🚨"):
    hero("THREAT ", "FINDINGS", "Every flagged record with plain-language reasons — explainable by design")
    if not need_data():
        sel = st.multiselect("Show risk levels", ["High", "Medium", "Low"], default=["High", "Medium", "Low"])
        v = flagged[flagged["risk"].isin(sel)]
        st.markdown(f'<div class="note">{len(v)} finding(s) — all require human verification</div>', unsafe_allow_html=True)
        for _, r in v.head(150).iterrows():
            col = COLORS[r["risk"]]
            why = "".join(f"<li>{x}</li>" for x in r["reasons"].split(" | "))
            st.markdown(f'<div class="finding" style="--c:{col}"><div class="top">{badge(r["risk"])}'
                        f'<b style="color:#fff">{r["user"] or "unknown"}</b> · {r["event_type"]} · '
                        f'{r["filename"] or "-"} · {r["ip_address"] or "-"} · {str(r["timestamp"])[:19]} · '
                        f'<b style="color:{col}">score {int(r["score"])}</b></div>'
                        f'<div class="scorebar" style="--c:{col}"><i style="width:{r["score"]}%"></i></div>'
                        f'<div class="why"><ul>{why}</ul></div></div>', unsafe_allow_html=True)
        if len(v) > 150:
            st.caption(f"Showing top 150 of {len(v)}. Use Evidence Explorer or Reports for the full list.")

# ---------- Timeline -------------------------------------------------------------
elif page.startswith("⏱️"):
    hero("EVENT ", "TIMELINE", "Reconstruct what happened, in order")
    if not need_data():
        users = sorted([u for u in flagged["user"].unique() if u])
        who = st.selectbox("Focus on user", ["(all flagged)"] + users)
        v = flagged if who == "(all flagged)" else df[(df["user"] == who) & (df["score"] > 0)]
        v = v.sort_values("timestamp").head(80)
        html = '<div class="chain">'
        for _, r in v.iterrows():
            col = COLORS[r["risk"]]
            html += (f'<div class="node"><span class="t">{str(r["timestamp"])[:19]}</span> {badge(r["risk"])} '
                     f'<b style="color:#fff">{r["user"] or "?"}</b> → {r["event_type"]} '
                     f'<span style="color:{col}">{r["filename"] or ""}</span> '
                     f'<span class="t">{r["ip_address"]}</span><div class="t">{r["reasons"].split(" | ")[0]}</div></div>')
        st.markdown(html + "</div>", unsafe_allow_html=True)
        st.markdown("### Hourly heat (events per hour of day)")
        hh = df.dropna(subset=["timestamp"]).groupby(df["timestamp"].dt.hour).size().reindex(range(24), fill_value=0)
        st.bar_chart(hh, color="#00e5ff")

# ---------- Integrity Lab --------------------------------------------------------
elif page.startswith("🧬"):
    hero("INTEGRITY ", "LAB", "SHA-256 verification — has this file changed since it was recorded?")
    t1, t2 = st.tabs(["VERIFY AGAINST RECORDED HASH", "HASH ANY FILE"])
    with t1:
        c1, c2 = st.columns(2)
        up = c1.file_uploader("File to verify", key="ver")
        manual = c2.text_input("Known-good SHA-256 (optional — else uses database baseline)").strip().lower()
        if up is not None:
            data = up.getvalue()
            cur = engine.sha256_bytes(data)
            st.markdown(f'<div class="term"><span class="p">current </span>{cur}</div>', unsafe_allow_html=True)
            base, src = None, ""
            if manual:
                base, src = manual, "user-supplied hash"
            else:
                rec = db.get_hash_for(up.name)
                if rec:
                    base, src = rec["sha256"], f"database baseline from {rec['uploaded_at']}"
            if base:
                st.markdown(f'<div class="term"><span class="p">baseline</span> {base}<br><span class="d">source: {src}</span></div>',
                            unsafe_allow_html=True)
                if base == cur:
                    st.markdown('<div class="verdict v-ok">✔ INTEGRITY VERIFIED — hashes match</div>', unsafe_allow_html=True)
                    db.log("INTEGRITY_OK", up.name)
                else:
                    diff = sum(a != b for a, b in zip(base, cur))
                    st.markdown(f'<div class="verdict v-bad">✖ FILE MODIFIED — hashes differ ({diff}/64 hex chars)</div>',
                                unsafe_allow_html=True)
                    db.log("INTEGRITY_FAIL", up.name)
            else:
                st.markdown('<div class="verdict v-new">ℹ NO BASELINE — enter a known hash or analyse this file first</div>',
                            unsafe_allow_html=True)
    with t2:
        up2 = st.file_uploader("Any file", key="any")
        if up2 is not None:
            d = up2.getvalue()
            st.markdown(f'<div class="term"><span class="p">$</span> sha256sum {up2.name}<br>{engine.sha256_bytes(d)}'
                        f'<br><span class="d">{len(d):,} bytes</span></div>', unsafe_allow_html=True)
    st.markdown('<div class="note">Tip: analyse a sample file, then change one character in it and '
                'verify again to see the tamper alert.</div>', unsafe_allow_html=True)

# ---------- Reports --------------------------------------------------------------
elif page.startswith("📄"):
    hero("INVESTIGATION ", "REPORTS", "Generate a downloadable report of flagged evidence")
    if not need_data():
        lv = st.multiselect("Include risk levels", ["High", "Medium", "Low"], default=["High", "Medium", "Low"])
        v = flagged[flagged["risk"].isin(lv)]
        st.markdown('<div class="cards">' + card("Findings in report", len(v), "", "#ff3b5c") +
                    card("Evidence file", s.fname, "source of findings", "#00e5ff", 20) + card("Case", s.case, "case reference", "#39ff88", 20) + '</div>',
                    unsafe_allow_html=True)
        c1, c2 = st.columns(2)
        pdf = report.build_pdf(s.case, s.fname, s.hash, len(df), v, s.notes, s.investigator)
        c1.download_button("⬇ DOWNLOAD PDF REPORT", pdf, f"{s.case}_report.pdf", "application/pdf", use_container_width=True)
        c2.download_button("⬇ DOWNLOAD FINDINGS (CSV)", report.build_csv(v), f"{s.case}_findings.csv", "text/csv",
                           use_container_width=True)
        st.markdown("### Preview")
        st.dataframe(v[["timestamp", "user", "event_type", "filename", "ip_address", "risk", "score", "reasons"]],
                     use_container_width=True, height=380)

# ---------- Case files & audit ---------------------------------------------------
else:
    hero("CASE FILES ", "& AUDIT", "Evidence register and chain-of-custody activity log", "CHAIN OF CUSTODY")
    ev = db.list_evidence()
    st.markdown("### Evidence register")
    if ev:
        st.dataframe(pd.DataFrame(ev), use_container_width=True)
        pick = st.selectbox("Open stored findings", [f'#{e["id"]} · {e["filename"]} · {e["uploaded_at"]}' for e in ev])
        eid = int(pick.split("·")[0].strip("# "))
        fd = pd.DataFrame(db.get_findings(eid))
        if len(fd):
            st.dataframe(fd.drop(columns=["id", "evidence_id"]), use_container_width=True, height=300)
    else:
        st.markdown('<div class="note">No evidence registered yet.</div>', unsafe_allow_html=True)
    st.markdown("### Audit trail")
    au = db.get_audit(60)
    html = '<div class="chain">' + "".join(
        f'<div class="node"><span class="t">{a["at"]}</span> <b style="color:#fff">{a["action"]}</b>'
        f'<div class="t">{a["detail"]}</div></div>' for a in au) + "</div>"
    st.markdown(html if au else '<div class="note">Audit log is empty.</div>', unsafe_allow_html=True)
