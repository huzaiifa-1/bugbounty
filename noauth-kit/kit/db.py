"""Findings database with an evidence gate, plus lessons learned from false positives."""
import hashlib
import json
import re
import sqlite3
import time
from urllib.parse import urlsplit

from .scope import ROOT

STATUSES = ("candidate", "suppressed", "verified", "reported", "accepted", "duplicate",
            "informative", "not-applicable", "false-positive")
AFTER_VERIFIED = ("reported", "accepted", "duplicate", "informative", "not-applicable")

SCHEMA = """
CREATE TABLE IF NOT EXISTS findings(
  id INTEGER PRIMARY KEY, fp TEXT UNIQUE, created TEXT, updated TEXT, program TEXT, check_id TEXT,
  url TEXT, param TEXT, title TEXT, severity TEXT, status TEXT, evidence TEXT, verification TEXT, notes TEXT);
CREATE TABLE IF NOT EXISTS lessons(
  id INTEGER PRIMARY KEY, created TEXT, check_id TEXT, url_regex TEXT, reason TEXT);
"""


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def connect():
    (ROOT / "runs").mkdir(exist_ok=True)
    con = sqlite3.connect(ROOT / "runs" / "findings.db")
    con.row_factory = sqlite3.Row
    con.executescript(SCHEMA)
    return con


def add(program, check_id, url, title, severity="info", param="", evidence="", notes=""):
    parts = urlsplit(url)
    key = "|".join((program, check_id, parts.netloc, parts.path, param))
    fp = hashlib.sha256(key.encode()).hexdigest()[:16]
    con = connect()
    with con:
        status = "candidate"
        for lesson in con.execute("SELECT * FROM lessons WHERE check_id IN (?, '*')", (check_id,)):
            if re.search(lesson["url_regex"], url):
                status, notes = "suppressed", f"lesson #{lesson['id']}: {lesson['reason']}"
                break
        cur = con.execute(
            "INSERT OR IGNORE INTO findings(fp,created,updated,program,check_id,url,param,title,severity,status,"
            "evidence,verification,notes) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (fp, now(), now(), program, check_id, url, param, title, severity, status, evidence, "", notes))
    new = cur.rowcount == 1
    if new and status == "candidate":
        print(f"  [candidate] {severity:<8} {check_id:<12} {url}" + (f" (param {param})" if param else ""))
    return new


def verify(finding_id, reproduced, control, impact):
    """A finding becomes 'verified' only with reproduction, a negative control and an impact statement."""
    if reproduced < 2:
        raise ValueError("Reproduce at least twice (--reproduced 2 or more)")
    if len(control.strip()) < 15 or len(impact.strip()) < 15:
        raise ValueError("Describe the negative control and the real impact (at least a sentence each)")
    record = json.dumps({"reproduced": reproduced, "control": control, "impact": impact, "at": now()})
    con = connect()
    with con:
        cur = con.execute("UPDATE findings SET status='verified', verification=?, updated=? WHERE id=?",
                          (record, now(), finding_id))
    if not cur.rowcount:
        raise ValueError(f"No finding #{finding_id}")


def set_status(finding_id, status, note=""):
    if status not in STATUSES or status == "verified":
        raise ValueError("Use one of: " + ", ".join(s for s in STATUSES if s != "verified") + " (or db verify)")
    con = connect()
    row = con.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()
    if not row:
        raise ValueError(f"No finding #{finding_id}")
    if status in AFTER_VERIFIED and not row["verification"]:
        raise ValueError("Not verified yet: run db verify first")
    with con:
        con.execute("UPDATE findings SET status=?, notes=?, updated=? WHERE id=?",
                    (status, note or row["notes"], now(), finding_id))


def add_lesson(check_id, url_regex, reason):
    re.compile(url_regex)
    if len(url_regex.strip(".*^$")) < 4:
        raise ValueError("url_regex is too broad; it would hide real findings")
    con = connect()
    with con:
        con.execute("INSERT INTO lessons(created,check_id,url_regex,reason) VALUES(?,?,?,?)",
                    (now(), check_id, url_regex, reason))


def rows(query, args=()):
    return [dict(r) for r in connect().execute(query, args)]
