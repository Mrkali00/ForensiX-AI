"""Detection engine: loading, preprocessing, rule-based detection, risk scoring,
optional ML anomaly detection (IsolationForest) and SHA-256 hashing.

All flags are TRIAGE LABELS that require human verification - not proof of wrongdoing.
"""
import hashlib
import io
import json

import pandas as pd

# ---- column aliases so differently named files still load ----------------------
ALIASES = {
    "timestamp": ["timestamp", "time", "datetime", "date", "event_time", "@timestamp"],
    "user": ["user", "username", "user_name", "account", "uid"],
    "event_type": ["event_type", "event", "action", "type", "event_name"],
    "filename": ["filename", "file", "file_name", "path", "file_path", "object"],
    "ip_address": ["ip_address", "ip", "src_ip", "source_ip", "remote_ip"],
    "status": ["status", "result", "outcome"],
}
CORE = list(ALIASES.keys())

SENSITIVE_PATTERNS = ["passwd", "shadow", "password", "secret", "credential", "id_rsa",
                      "confidential", "payroll", "salary", "backup", ".key", "private", "financial"]
EXFIL_EXT = [".zip", ".rar", ".7z", ".tar", ".gz", ".sql", ".bak"]
SUSPICIOUS_EVENTS = {"file_delete": 20, "file_deleted": 20, "delete": 20, "privilege_escalation": 40,
                     "usb_insert": 20, "usb_connected": 20, "file_copy": 15, "file_download": 15,
                     "log_cleared": 50, "account_created": 20, "password_change": 10}

FAILED_THRESHOLD = 5          # failed logins from one user/IP in the window
FAILED_WINDOW_MIN = 10
OFF_HOURS = (0, 5)            # 00:00-04:59
BULK_FILE_THRESHOLD = 8       # file events by one user in 10 minutes


# ---- hashing --------------------------------------------------------------------
def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


# ---- loading + preprocessing ----------------------------------------------------
def load_evidence(name: str, data: bytes) -> pd.DataFrame:
    lname = name.lower()
    if lname.endswith(".csv"):
        df = pd.read_csv(io.BytesIO(data))
    elif lname.endswith(".json"):
        obj = json.loads(data.decode("utf-8"))
        if isinstance(obj, dict):
            for v in obj.values():
                if isinstance(v, list):
                    obj = v
                    break
            else:
                obj = [obj]
        df = pd.json_normalize(obj)
    else:
        raise ValueError("Unsupported format - upload a CSV or JSON file.")
    if df.empty:
        raise ValueError("The file contains no records.")
    return df


def preprocess(df: pd.DataFrame):
    """Map columns to a standard schema, clean values. Returns (df, notes)."""
    notes = []
    lower = {c.lower().strip(): c for c in df.columns}
    out = pd.DataFrame(index=df.index)
    for std, options in ALIASES.items():
        src = next((lower[o] for o in options if o in lower), None)
        if src:
            out[std] = df[src]
            if src != std:
                notes.append(f"Mapped column '{src}' -> '{std}'")
        else:
            out[std] = None
            notes.append(f"Column '{std}' not found - related rules disabled")
    n0 = len(out)
    out["timestamp"] = pd.to_datetime(out["timestamp"], errors="coerce")
    bad_ts = int(out["timestamp"].isna().sum())
    if bad_ts:
        notes.append(f"{bad_ts} record(s) have missing/invalid timestamps")
    for c in ["user", "event_type", "filename", "ip_address", "status"]:
        out[c] = out[c].astype("string").str.strip().fillna("")
    out["event_type"] = out["event_type"].str.lower().str.replace(" ", "_")
    out["status"] = out["status"].str.lower()
    dups = int(out.duplicated().sum())
    if dups:
        notes.append(f"{dups} exact duplicate record(s) detected (kept for evidence integrity)")
    out["row_id"] = range(1, n0 + 1)
    out = out.sort_values("timestamp", na_position="last").reset_index(drop=True)
    return out, notes


# ---- rule-based detection -------------------------------------------------------
def _is_failed(r):
    et, st = r["event_type"], r["status"]
    return ("fail" in et) or (et in ("login", "logon", "login_attempt") and st in ("fail", "failed", "failure", "denied"))


def _is_success_login(r):
    return r["event_type"] in ("login", "logon", "login_success", "login_attempt") and r["status"] in ("success", "ok", "succeeded", "")


def detect(df: pd.DataFrame) -> pd.DataFrame:
    """Return df with columns: score, risk, reasons, rules (list)."""
    df = df.copy()
    df["score"] = 0
    reasons = {i: [] for i in df.index}

    def add(idx, pts, text):
        df.at[idx, "score"] += pts
        reasons[idx].append(text)

    failed_mask = df.apply(_is_failed, axis=1)

    # RULE 1 - repeated failed logins (sliding window per user and per IP)
    for key in ("user", "ip_address"):
        sub = df[failed_mask & (df[key] != "") & df["timestamp"].notna()]
        for val, g in sub.groupby(key):
            g = g.sort_values("timestamp")
            times = g["timestamp"].tolist()
            idxs = g.index.tolist()
            j = 0
            hit = set()
            for i in range(len(times)):
                while (times[i] - times[j]).total_seconds() > FAILED_WINDOW_MIN * 60:
                    j += 1
                if i - j + 1 >= FAILED_THRESHOLD:
                    hit.update(idxs[j:i + 1])
            for ix in hit:
                add(ix, 35, f"Brute-force pattern: ≥{FAILED_THRESHOLD} failed logins for {key} '{val}' within {FAILED_WINDOW_MIN} min")

    # RULE 2 - successful login right after a failure burst (possible compromise)
    for user, g in df[df["user"] != ""].groupby("user"):
        g = g.sort_values("timestamp")
        fails = 0
        for ix, r in g.iterrows():
            if failed_mask[ix]:
                fails += 1
            else:
                if _is_success_login(r) and fails >= FAILED_THRESHOLD:
                    add(ix, 40, f"Successful login after {fails} consecutive failures for '{user}' (possible account compromise)")
                if _is_success_login(r):
                    fails = 0

    # RULE 3 - off-hours activity
    hrs = df["timestamp"].dt.hour
    off = hrs.between(OFF_HOURS[0], OFF_HOURS[1] - 1)
    for ix in df.index[off.fillna(False)]:
        add(ix, 15, f"Activity at unusual hour ({df.at[ix, 'timestamp'].strftime('%H:%M')})")

    # RULE 4 - sensitive file access / exfil-style extension
    for ix, r in df.iterrows():
        f = r["filename"].lower()
        if not f:
            continue
        if any(p in f for p in SENSITIVE_PATTERNS) and r["event_type"] not in ("login", "logon"):
            add(ix, 25, f"Sensitive file touched: '{r['filename']}'")
        if any(f.endswith(e) for e in EXFIL_EXT) and r["event_type"] in ("file_create", "file_copy", "file_download", "file_write", "file_access"):
            add(ix, 15, f"Archive/data-dump file activity ('{r['filename']}') - possible staging for exfiltration")

    # RULE 5 - inherently risky event types
    for ix, r in df.iterrows():
        pts = SUSPICIOUS_EVENTS.get(r["event_type"])
        if pts:
            add(ix, pts, f"High-impact event type: {r['event_type']}")

    # RULE 6 - bulk file activity burst by one user
    fe = df[df["event_type"].str.startswith("file") & (df["user"] != "") & df["timestamp"].notna()]
    for user, g in fe.groupby("user"):
        g = g.sort_values("timestamp")
        times, idxs = g["timestamp"].tolist(), g.index.tolist()
        j, hit = 0, set()
        for i in range(len(times)):
            while (times[i] - times[j]).total_seconds() > 600:
                j += 1
            if i - j + 1 >= BULK_FILE_THRESHOLD:
                hit.update(idxs[j:i + 1])
        for ix in hit:
            add(ix, 25, f"Bulk file activity: ≥{BULK_FILE_THRESHOLD} file events by '{user}' within 10 min")

    # RULE 7 - user seen from many IPs
    ipn = df[(df["user"] != "") & (df["ip_address"] != "")].groupby("user")["ip_address"].nunique()
    for user in ipn[ipn >= 4].index:
        for ix in df.index[(df["user"] == user) & _first_of(df, user)]:
            add(ix, 20, f"User '{user}' observed from {ipn[user]} distinct IP addresses")

    # RULE 8 - missing / invalid timestamp
    for ix in df.index[df["timestamp"].isna()]:
        add(ix, 10, "Missing or invalid timestamp (possible tampering or corrupted record)")

    df["score"] = df["score"].clip(upper=100)
    df["reasons"] = [" | ".join(reasons[i]) for i in df.index]
    df["risk"] = df["score"].apply(risk_label)
    return df


def _first_of(df, user):
    """Boolean mask marking only the first row of a user (avoid flagging every row for multi-IP)."""
    m = pd.Series(False, index=df.index)
    first = df[df["user"] == user].index[:1]
    m.loc[first] = True
    return m


def risk_label(score: int) -> str:
    if score >= 60:
        return "High"
    if score >= 30:
        return "Medium"
    if score > 0:
        return "Low"
    return "Info"


# ---- optional ML layer ----------------------------------------------------------
def ml_anomaly(df: pd.DataFrame, contamination=0.05) -> pd.DataFrame:
    """IsolationForest over simple behavioural features. Adds ml_anomaly (bool) and ml_score."""
    from sklearn.ensemble import IsolationForest

    d = df.copy()
    ts = d["timestamp"]
    feat = pd.DataFrame({
        "hour": ts.dt.hour.fillna(12),
        "weekday": ts.dt.weekday.fillna(0),
        "is_failed": d.apply(_is_failed, axis=1).astype(int),
        "user_events": d.groupby("user")["row_id"].transform("count"),
        "ip_events": d.groupby("ip_address")["row_id"].transform("count"),
        "event_freq": d.groupby("event_type")["row_id"].transform("count"),
        "name_len": d["filename"].str.len().fillna(0),
    })
    if len(d) < 20:
        d["ml_anomaly"], d["ml_score"] = False, 0.0
        return d
    model = IsolationForest(n_estimators=150, contamination=contamination, random_state=42)
    pred = model.fit_predict(feat)
    raw = -model.score_samples(feat)
    d["ml_anomaly"] = pred == -1
    d["ml_score"] = ((raw - raw.min()) / (raw.max() - raw.min() + 1e-9) * 100).round(1)
    return d


def merge_ml(df: pd.DataFrame) -> pd.DataFrame:
    """Blend ML anomalies into the scoring (adds a reason, +15 points)."""
    for ix in df.index[df["ml_anomaly"]]:
        df.at[ix, "score"] = min(100, df.at[ix, "score"] + 15)
        txt = f"ML anomaly (Isolation Forest score {df.at[ix, 'ml_score']})"
        df.at[ix, "reasons"] = (df.at[ix, "reasons"] + " | " + txt).strip(" |")
    df["risk"] = df["score"].apply(risk_label)
    return df


# ---- full pipeline --------------------------------------------------------------
def analyse(name: str, data: bytes, use_ml=True, original_hash=None):
    """Run the pipeline on CSV/JSON bytes. original_hash lets callers keep the hash of the
    ORIGINAL uploaded file when `data` is a converted copy."""
    raw = load_evidence(name, data)
    df, notes = preprocess(raw)
    df = detect(df)
    if use_ml:
        df = merge_ml(ml_anomaly(df))
    else:
        df["ml_anomaly"], df["ml_score"] = False, 0.0
    return df, notes, original_hash or sha256_bytes(data)
