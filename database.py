import sqlite3
import json
import os
from datetime import datetime

DB_PATH = "threatscan.db"

class ThreatScanDB:
    def __init__(self, db_path=DB_PATH):
        self.db_path = db_path
        self.init_db()

    def _connect(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def init_db(self):
        with self._connect() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS scans (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    url         TEXT NOT NULL,
                    score       INTEGER NOT NULL,
                    verdict     TEXT NOT NULL,
                    flags       TEXT,
                    checks      TEXT,
                    ai_analysis TEXT,
                    sensitivity TEXT DEFAULT 'medium',
                    source      TEXT DEFAULT 'single',
                    scanned_at  DATETIME DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE IF NOT EXISTS bulk_sessions (
                    id           INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_name TEXT,
                    total_urls   INTEGER,
                    high_risk    INTEGER,
                    suspicious   INTEGER,
                    safe         INTEGER,
                    created_at   DATETIME DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE IF NOT EXISTS bulk_items (
                    id         INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id INTEGER REFERENCES bulk_sessions(id),
                    url        TEXT,
                    score      INTEGER,
                    verdict    TEXT,
                    flags      TEXT,
                    scanned_at DATETIME DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE IF NOT EXISTS settings (
                    key        TEXT PRIMARY KEY,
                    value      TEXT,
                    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
                );
                CREATE INDEX IF NOT EXISTS idx_scans_score   ON scans(score);
                CREATE INDEX IF NOT EXISTS idx_scans_verdict ON scans(verdict);
                CREATE INDEX IF NOT EXISTS idx_scans_time    ON scans(scanned_at);
                CREATE INDEX IF NOT EXISTS idx_bulk_session  ON bulk_items(session_id);
            """)
        self._seed_demo_data()

    def _seed_demo_data(self):
        if self.count_scans() > 0:
            return
        demo = [
            ("https://www.google.com",       5,  "LIKELY SAFE",  "[]"),
            ("https://github.com",            3,  "LIKELY SAFE",  "[]"),
            ("http://192.168.1.1/login",     75,  "HIGH RISK",    '["IP address as hostname","No HTTPS","Phishing keyword: login"]'),
            ("http://paypa1-secure.tk/verify.exe", 95, "HIGH RISK", '["No HTTPS","Suspicious TLD: .tk","Executable file: .exe","Phishing keyword: verify","Typosquatting"]'),
            ("https://bit.ly/3xAb12k",       30,  "SUSPICIOUS",   '["URL shortener detected"]'),
            ("http://apple-id-update.xyz/confirm", 72, "HIGH RISK", '["No HTTPS","Suspicious TLD: .xyz","Brand spoofing: apple","Phishing keyword: confirm"]'),
            ("https://stackoverflow.com",     2,  "LIKELY SAFE",  "[]"),
            ("http://login.paypal.com.verify.ru/signin", 88, "HIGH RISK", '["No HTTPS","Brand spoofing: paypal","Phishing keyword: login","Phishing keyword: signin"]'),
            ("https://www.amazon.com",         4,  "LIKELY SAFE",  "[]"),
            ("http://free-prize-winner.tk/claim?ref=aHR0cHM6Ly9ldmlsLmNvbQ==", 98, "HIGH RISK", '["No HTTPS","Suspicious TLD: .tk","Base64 encoded parameters","Phishing keyword: claim"]'),
        ]
        with self._connect() as conn:
            for url, score, verdict, flags in demo:
                conn.execute(
                    "INSERT INTO scans (url, score, verdict, flags, source) VALUES (?,?,?,?,'demo')",
                    (url, score, verdict, flags)
                )

    def save_scan(self, url, score, verdict, flags, checks, ai_analysis="", sensitivity="medium", source="single"):
        with self._connect() as conn:
            cursor = conn.execute(
                """INSERT INTO scans (url, score, verdict, flags, checks, ai_analysis, sensitivity, source)
                   VALUES (?,?,?,?,?,?,?,?)""",
                (url, score, verdict,
                 json.dumps(flags), json.dumps(checks),
                 ai_analysis, sensitivity, source)
            )
            return cursor.lastrowid

    def get_all_scans(self, limit=500):
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM scans ORDER BY scanned_at DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    def get_scan_by_id(self, scan_id):
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
            return dict(row) if row else None

    def delete_scan(self, scan_id):
        with self._connect() as conn:
            conn.execute("DELETE FROM scans WHERE id=?", (scan_id,))

    def clear_all_scans(self):
        with self._connect() as conn:
            conn.execute("DELETE FROM scans WHERE source != 'demo'")

    def clear_everything(self):
        with self._connect() as conn:
            conn.execute("DELETE FROM scans")
            conn.execute("DELETE FROM bulk_sessions")
            conn.execute("DELETE FROM bulk_items")

    def count_scans(self):
        with self._connect() as conn:
            return conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]

    def get_stats(self):
        with self._connect() as conn:
            total    = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
            high     = conn.execute("SELECT COUNT(*) FROM scans WHERE score>=60").fetchone()[0]
            susp     = conn.execute("SELECT COUNT(*) FROM scans WHERE score>=25 AND score<60").fetchone()[0]
            safe     = conn.execute("SELECT COUNT(*) FROM scans WHERE score<25").fetchone()[0]
            avg_row  = conn.execute("SELECT AVG(score) FROM scans").fetchone()[0]
            avg      = round(avg_row or 0, 1)
            rows     = conn.execute("SELECT flags FROM scans WHERE flags IS NOT NULL").fetchall()
        flag_counts = {}
        for r in rows:
            try:
                for f in json.loads(r[0] or "[]"):
                    key = f.split(":")[0].strip()
                    flag_counts[key] = flag_counts.get(key, 0) + 1
            except Exception:
                pass
        top_flag = max(flag_counts, key=flag_counts.get) if flag_counts else "None"
        return {"total": total, "high_risk": high, "suspicious": susp,
                "safe": safe, "avg_score": avg, "top_flag": top_flag,
                "flag_counts": flag_counts}

    def save_bulk_session(self, session_name, items):
        verdicts = [i["verdict"] for i in items]
        high = sum(1 for v in verdicts if v == "HIGH RISK")
        susp = sum(1 for v in verdicts if v == "SUSPICIOUS")
        safe = sum(1 for v in verdicts if v == "LIKELY SAFE")
        with self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO bulk_sessions (session_name,total_urls,high_risk,suspicious,safe) VALUES (?,?,?,?,?)",
                (session_name, len(items), high, susp, safe)
            )
            sid = cur.lastrowid
            for item in items:
                conn.execute(
                    "INSERT INTO bulk_items (session_id,url,score,verdict,flags) VALUES (?,?,?,?,?)",
                    (sid, item["url"], item["score"], item["verdict"], json.dumps(item.get("flags", [])))
                )
        return sid

    def get_bulk_sessions(self):
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM bulk_sessions ORDER BY created_at DESC").fetchall()
            return [dict(r) for r in rows]

    def get_setting(self, key, default=None):
        with self._connect() as conn:
            row = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
            return row[0] if row else default

    def save_setting(self, key, value):
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO settings (key,value,updated_at) VALUES (?,?,CURRENT_TIMESTAMP) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=CURRENT_TIMESTAMP",
                (key, str(value))
            )

    def run_query(self, sql):
        try:
            with self._connect() as conn:
                rows = conn.execute(sql).fetchall()
                return [dict(r) for r in rows], None
        except Exception as e:
            return [], str(e)

    def get_db_size(self):
        try:
            return round(os.path.getsize(self.db_path) / 1024, 1)
        except Exception:
            return 0

    def vacuum(self):
        with self._connect() as conn:
            conn.execute("VACUUM")
