"""RFID access-control backend (Flask + SQLite). ((flask used due to it being extremely lightweight and less resource intensive than other options))
"""
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager
from datetime import datetime
from functools import wraps
from pathlib import Path

from flask import (Flask, Response, g, jsonify, redirect, render_template,
                   request, session)

BASE = Path(__file__).resolve().parent
DB_PATH = os.environ.get("RFID_DB", str(BASE / "rfid.db"))
SECRETS_PATH = Path(os.environ.get("RFID_SECRETS", str(BASE / "secrets.json")))

# ---------------------------------------------------------------- tunables
LOCKOUT_FAILS = 5        # failed auth attempts ...
LOCKOUT_WINDOW = 60      # ... within this many seconds ...
LOCKOUT_SECONDS = 120    # ... lock the reader / card for this long
TORN_WINDOW = 15         # seconds a re-tap with the previous counter is tolerated
COMMAND_TTL = 60         # seconds before an unfinished read/write command expires
READER_ONLINE_SECS = 10  # reader counts as online if it polled this recently
MAC_LEN = 12


# ----------------------------------------------------------------- secrets (Test stuff, i should delete after)
def load_secrets():
    if SECRETS_PATH.exists():
        return json.loads(SECRETS_PATH.read_text())
    s = {
        "master_key": secrets.token_hex(32),
        "device_key": secrets.token_hex(16),
        "flask_secret": secrets.token_hex(32),
        "admin_user": "admin",
        "admin_pass": secrets.token_urlsafe(9),
    }
    SECRETS_PATH.write_text(json.dumps(s, indent=2))
    try:
        os.chmod(SECRETS_PATH, 0o600)
    except OSError:
        pass
    return s


SECRETS = load_secrets()
MASTER_KEY = bytes.fromhex(SECRETS["master_key"])
DEVICE_KEY = SECRETS["device_key"]
ADMIN_USER = os.environ.get("ADMIN_USER", SECRETS["admin_user"])
ADMIN_PASS = os.environ.get("ADMIN_PASS", SECRETS["admin_pass"])

app = Flask(__name__)
app.secret_key = SECRETS["flask_secret"]
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")

# ---------------------------------------------------------------- database
SCHEMA = """
CREATE TABLE IF NOT EXISTS rules (
    id INTEGER PRIMARY KEY,
    name TEXT UNIQUE NOT NULL,
    days TEXT NOT NULL DEFAULT '0,1,2,3,4,5,6',      -- 0 = Monday
    start_time TEXT NOT NULL DEFAULT '00:00',
    end_time TEXT NOT NULL DEFAULT '23:59'
);
CREATE TABLE IF NOT EXISTS cards (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    uid TEXT UNIQUE,
    rule_id INTEGER REFERENCES rules(id) ON DELETE SET NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    expires_at REAL,
    max_uses INTEGER,
    use_count INTEGER NOT NULL DEFAULT 0,
    counter INTEGER NOT NULL DEFAULT 0,          -- last counter confirmed on the card
    pending_counter INTEGER,                     -- issued but not yet confirmed
    pending_at REAL,
    provisioned INTEGER NOT NULL DEFAULT 0,
    cloned INTEGER NOT NULL DEFAULT 0,
    last_seen REAL,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    type TEXT NOT NULL,       -- unlock lock deny expiry key_write tamper lockout admin system
    severity TEXT NOT NULL DEFAULT 'info',   -- info | warn | alert
    reader TEXT,
    card_id INTEGER,
    uid TEXT,
    card_name TEXT,
    message TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE TABLE IF NOT EXISTS failures (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL, scope TEXT NOT NULL, key TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_failures ON failures(scope, key, ts);
CREATE TABLE IF NOT EXISTS lockouts (
    scope TEXT NOT NULL, key TEXT NOT NULL, until REAL NOT NULL, reason TEXT,
    PRIMARY KEY (scope, key)
);
CREATE TABLE IF NOT EXISTS readers (id TEXT PRIMARY KEY, last_seen REAL NOT NULL);
CREATE TABLE IF NOT EXISTS commands (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    type TEXT NOT NULL,                 -- write | read
    card_id INTEGER,
    reader TEXT,
    status TEXT NOT NULL DEFAULT 'pending',  -- pending active done failed expired
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    result TEXT
);
"""


def open_db():
    conn = sqlite3.connect(DB_PATH, timeout=10, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=10000")
    return conn


def init_db():
    db = open_db()
    db.execute("PRAGMA journal_mode=WAL")
    db.executescript(SCHEMA)
    if not db.execute("SELECT 1 FROM rules LIMIT 1").fetchone():
        db.execute("INSERT INTO rules(name,days,start_time,end_time) VALUES "
                   "('Always','0,1,2,3,4,5,6','00:00','23:59')")
        db.execute("INSERT INTO rules(name,days,start_time,end_time) VALUES "
                   "('Office hours','0,1,2,3,4','08:00','17:00')")
    db.close()


def get_db():
    if "db" not in g:
        g.db = open_db()
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


@contextmanager
def tx(db):
    db.execute("BEGIN IMMEDIATE")
    try:
        yield
        db.execute("COMMIT")
    except BaseException:
        db.execute("ROLLBACK")
        raise


# ----------------------------------------------------------------- helpers
def clean_reader(v):
    v = re.sub(r"[^A-Za-z0-9_.-]", "", str(v or ""))[:32]
    return v or "unknown"


def norm_uid(v):
    if not isinstance(v, str):
        return None
    v = v.strip().replace(":", "").replace(" ", "").upper()
    if 8 <= len(v) <= 20 and len(v) % 2 == 0 and re.fullmatch(r"[0-9A-F]+", v):
        return v
    return None


def parse_hex(v):
    if not isinstance(v, str):
        return None
    try:
        return bytes.fromhex(v)
    except ValueError:
        return None


def compute_mac(uid_bytes, counter):
    msg = b"RFID1" + uid_bytes + counter.to_bytes(4, "big")
    return hmac.new(MASTER_KEY, msg, hashlib.sha256).digest()[:MAC_LEN]


def make_block(uid_bytes, counter):
    counter &= 0xFFFFFFFF
    return counter.to_bytes(4, "big") + compute_mac(uid_bytes, counter)


def log_event(db, etype, message, severity="info", reader=None, card=None, uid=None):
    if card is not None and uid is None:
        uid = card["uid"]
    db.execute(
        "INSERT INTO events(ts,type,severity,reader,card_id,uid,card_name,message) "
        "VALUES (?,?,?,?,?,?,?,?)",
        (time.time(), etype, severity, reader,
         card["id"] if card is not None else None, uid,
         card["name"] if card is not None else None, message))


def touch_reader(db, reader, now):
    db.execute("INSERT INTO readers(id,last_seen) VALUES (?,?) "
               "ON CONFLICT(id) DO UPDATE SET last_seen=excluded.last_seen",
               (reader, now))


# --------------------------------------------------------------- auth guards
_bad_key_log = {}


def device_required(f):
    @wraps(f)
    def wrapper(*a, **k):
        key = request.headers.get("X-Device-Key", "")
        if not hmac.compare_digest(key.encode(), DEVICE_KEY.encode()):
            ip = request.remote_addr or "?"
            now = time.time()
            if now - _bad_key_log.get(ip, 0) > 10:      # throttle log spam
                _bad_key_log[ip] = now
                log_event(get_db(), "tamper",
                          f"Request with invalid device key from {ip}", "alert")
            return jsonify(error="invalid device key"), 401
        return f(*a, **k)
    return wrapper


def login_required(f):
    @wraps(f)
    def wrapper(*a, **k):
        if not session.get("admin"):
            if request.path.startswith("/api/"):
                return jsonify(error="unauthorized"), 401
            return redirect("/login?next=" + request.path)
        return f(*a, **k)
    return wrapper


# ------------------------------------------------------------- rules engine
def check_rules(card, rule, now):
    """Return (allowed, reason, event_type)."""
    if not card["enabled"]:
        return False, "card is disabled", "deny"
    if card["expires_at"] is not None and now > card["expires_at"]:
        return False, "card has expired", "expiry"
    if card["max_uses"] is not None and card["use_count"] >= card["max_uses"]:
        return False, "use limit reached", "expiry"
    if rule is not None:
        t = datetime.fromtimestamp(now)
        days = {int(d) for d in rule["days"].split(",") if d.strip() != ""}
        if t.weekday() not in days:
            return False, "not allowed on this day", "deny"
        hm, s, e = t.strftime("%H:%M"), rule["start_time"], rule["end_time"]
        inside = (s <= hm <= e) if s <= e else (hm >= s or hm <= e)  # overnight window
        if not inside:
            return False, f"outside allowed hours ({s}-{e})", "deny"
    return True, "", None


# ----------------------------------------------------------------- lockout
def active_lockout(db, scope, key, now):
    if not key:
        return None
    row = db.execute("SELECT until FROM lockouts WHERE scope=? AND key=?",
                     (scope, key)).fetchone()
    if row and row["until"] > now:
        return row["until"]
    if row:
        db.execute("DELETE FROM lockouts WHERE scope=? AND key=?", (scope, key))
    return None


def record_failure(db, reader, uid, now):
    """Count an authentication failure; start a lockout when the limit is hit."""
    db.execute("DELETE FROM failures WHERE ts < ?", (now - 600,))
    for scope, key in (("reader", reader), ("card", uid)):
        if not key:
            continue
        db.execute("INSERT INTO failures(ts,scope,key) VALUES (?,?,?)", (now, scope, key))
        n = db.execute("SELECT COUNT(*) FROM failures WHERE scope=? AND key=? AND ts>?",
                       (scope, key, now - LOCKOUT_WINDOW)).fetchone()[0]
        if n >= LOCKOUT_FAILS and not active_lockout(db, scope, key, now):
            db.execute("INSERT OR REPLACE INTO lockouts(scope,key,until,reason) VALUES (?,?,?,?)",
                       (scope, key, now + LOCKOUT_SECONDS, f"{n} failed attempts"))
            log_event(db, "lockout",
                      f"{scope.capitalize()} {key} locked out for {LOCKOUT_SECONDS}s "
                      f"after {n} failed attempts", "alert", reader,
                      uid=uid if scope == "card" else None)


_ignored_log = {}


# --------------------------------------------------------------- tap logic
def process_tap(db, reader, uid, block, now):
    def deny(ui, reason, message, **extra):
        return {"result": "denied", "ui": ui, "reason": reason, "message": message, **extra}

    # 1. brute-force lockouts (reader first, then the card's UID)
    for scope, key in (("reader", reader), ("card", uid)):
        until = active_lockout(db, scope, key, now)
        if until:
            if now - _ignored_log.get((scope, key), 0) > 5:
                _ignored_log[(scope, key)] = now
                log_event(db, "deny", f"Tap ignored: {scope} {key} is locked out",
                          "warn", reader, uid=uid)
            return deny("lockout", "locked_out", f"{scope} locked out",
                        lockout=int(until - now) + 1)

    card = db.execute("SELECT * FROM cards WHERE uid=?", (uid,)).fetchone()

    # 2. authenticity
    if card is None:
        log_event(db, "deny", f"Unknown card {uid}", "warn", reader, uid=uid)
        record_failure(db, reader, uid, now)
        return deny("deny", "unknown_card", "unknown card")

    if block is None or len(block) != 16 or not any(block):   # missing or blank block
        log_event(db, "tamper",
                  f"UID {uid} ({card['name']}) presented without a valid data block "
                  f"- possible UID-only clone", "alert", reader, card)
        record_failure(db, reader, uid, now)
        return deny("alert", "bad_block", "card data missing or unreadable")

    counter = int.from_bytes(block[:4], "big")
    if not hmac.compare_digest(block[4:], compute_mac(bytes.fromhex(uid), counter)):
        log_event(db, "tamper",
                  f"Invalid MAC for {card['name']} - forged or corrupted card data",
                  "alert", reader, card)
        record_failure(db, reader, uid, now)
        return deny("alert", "bad_mac", "invalid card signature")

    # 3. already flagged?
    if card["cloned"]:
        log_event(db, "deny", f"{card['name']} is flagged as cloned; rejected until an "
                  f"admin clears or re-provisions it", "warn", reader, card)
        return deny("alert", "flagged_cloned", "card flagged as cloned")

    # 4. rolling counter (clone detection)
    expected, pending = card["counter"], card["pending_counter"]
    ok = False
    if counter == expected:
        if pending is None:
            ok = True
        elif now - (card["pending_at"] or 0) <= TORN_WINDOW:
            ok = True                      # torn write: card never received `pending`
    elif pending is not None and counter == pending:
        ok = True                          # write succeeded, confirm request was lost
    if not ok:
        db.execute("UPDATE cards SET cloned=1 WHERE id=?", (card["id"],))
        log_event(db, "tamper",
                  f"Clone suspected: {card['name']} presented counter {counter}, "
                  f"server expected {expected}. Card flagged.", "alert", reader, card)
        record_failure(db, reader, uid, now)
        return deny("alert", "clone_suspected", "clone suspected")

    # 5. business rules
    rule = None
    if card["rule_id"] is not None:
        rule = db.execute("SELECT * FROM rules WHERE id=?", (card["rule_id"],)).fetchone()
    allowed, reason, etype = check_rules(card, rule, now)
    if not allowed:
        log_event(db, etype, f"{card['name']}: {reason}", "warn", reader, card)
        return deny("deny", etype if etype == "expiry" else "rule", reason)

    # 6. grant: advance the counter
    new_counter = (counter + 1) & 0xFFFFFFFF
    new_block = make_block(bytes.fromhex(uid), new_counter)
    db.execute("UPDATE cards SET counter=?, pending_counter=?, pending_at=?, "
               "use_count=use_count+1, last_seen=? WHERE id=?",
               (counter, new_counter, now, now, card["id"]))
    log_event(db, "unlock", f"Access granted: {card['name']}", "info", reader, card)
    return {"result": "granted", "ui": "ok", "name": card["name"], "block": new_block.hex()}


@app.post("/api/tap")
@device_required
def api_tap():
    d = request.get_json(silent=True) or {}
    reader = clean_reader(d.get("reader"))
    uid = norm_uid(d.get("uid"))
    if uid is None:
        return jsonify(error="invalid uid"), 400
    block = parse_hex(d.get("block"))
    db, now = get_db(), time.time()
    with tx(db):
        touch_reader(db, reader, now)
        resp = process_tap(db, reader, uid, block, now)
    return jsonify(resp)


@app.post("/api/confirm")
@device_required
def api_confirm():
    d = request.get_json(silent=True) or {}
    uid = norm_uid(d.get("uid"))
    db = get_db()
    with tx(db):
        db.execute("UPDATE cards SET counter=pending_counter, pending_counter=NULL, "
                   "pending_at=NULL WHERE uid=? AND pending_counter IS NOT NULL", (uid,))
    return jsonify(ok=True)


@app.post("/api/event")
@device_required
def api_device_event():
    d = request.get_json(silent=True) or {}
    etype = d.get("type")
    if etype not in ("lock", "tamper", "system"):
        return jsonify(error="type must be lock, tamper or system"), 400
    reader = clean_reader(d.get("reader"))
    db = get_db()
    touch_reader(db, reader, time.time())
    log_event(db, etype, str(d.get("message") or etype)[:200],
              "alert" if etype == "tamper" else "info", reader)
    return jsonify(ok=True)


# ----------------------------------------------- read/write command queue
def expire_commands(db, now):
    db.execute("UPDATE commands SET status='expired', updated_at=? "
               "WHERE status IN ('pending','active') AND created_at < ?",
               (now, now - COMMAND_TTL))


@app.get("/api/commands")
@device_required
def api_commands():
    """Reader polls this. Doubles as its heartbeat."""
    reader = clean_reader(request.args.get("reader"))
    db, now = get_db(), time.time()
    with tx(db):
        touch_reader(db, reader, now)
        expire_commands(db, now)
        row = db.execute(
            "SELECT c.*, k.name AS card_name FROM commands c "
            "LEFT JOIN cards k ON k.id = c.card_id "
            "WHERE c.status='pending' AND (c.reader IS NULL OR c.reader=?) "
            "ORDER BY c.id LIMIT 1", (reader,)).fetchone()
        if row is None:
            return jsonify(command=None)
        db.execute("UPDATE commands SET status='active', reader=?, updated_at=? WHERE id=?",
                   (reader, now, row["id"]))
    return jsonify(command={"id": row["id"], "type": row["type"], "card": row["card_name"]})


@app.post("/api/commands/<int:cid>/claim")
@device_required
def api_claim(cid):
    """Pico presents a UID for a write command and gets the block to write."""
    d = request.get_json(silent=True) or {}
    uid = norm_uid(d.get("uid"))
    if uid is None:
        return jsonify(error="invalid uid"), 400
    db, now = get_db(), time.time()
    with tx(db):
        cmd = db.execute("SELECT * FROM commands WHERE id=?", (cid,)).fetchone()
        if not cmd or cmd["type"] != "write" or cmd["status"] != "active":
            return jsonify(error="command not active"), 409
        card = db.execute("SELECT * FROM cards WHERE id=?", (cmd["card_id"],)).fetchone()
        if card is None:
            db.execute("UPDATE commands SET status='failed', result=?, updated_at=? WHERE id=?",
                       (json.dumps({"error": "card record was deleted"}), now, cid))
            return jsonify(error="card record was deleted"), 409
        other = db.execute("SELECT name FROM cards WHERE uid=? AND id!=?",
                           (uid, card["id"])).fetchone()
        if other:
            msg = f"UID {uid} already belongs to {other['name']}"
            db.execute("UPDATE commands SET status='failed', result=?, updated_at=? WHERE id=?",
                       (json.dumps({"error": msg}), now, cid))
            log_event(db, "key_write", f"Write for {card['name']} refused: {msg}",
                      "warn", cmd["reader"], card)
            return jsonify(error=msg), 409
        # Re-provisioning continues the counter forward so every older copy goes stale.
        start = 0
        if card["provisioned"]:
            start = (max(card["counter"], card["pending_counter"] or 0) + 1) & 0xFFFFFFFF
        block = make_block(bytes.fromhex(uid), start)
        db.execute("UPDATE commands SET result=?, updated_at=? WHERE id=?",
                   (json.dumps({"uid": uid, "counter": start}), now, cid))
    return jsonify(block=block.hex(), counter=start)


def analyse_block(db, uid, block):
    res = {"uid": uid, "block": block.hex() if block else None, "mac_valid": False}
    if block and len(block) == 16 and uid:
        counter = int.from_bytes(block[:4], "big")
        res["counter"] = counter
        res["mac_valid"] = hmac.compare_digest(block[4:], compute_mac(bytes.fromhex(uid), counter))
    card = db.execute("SELECT name, counter FROM cards WHERE uid=?", (uid,)).fetchone() if uid else None
    res["card"] = card["name"] if card else None
    res["server_counter"] = card["counter"] if card else None
    return res


@app.post("/api/commands/<int:cid>/done")
@device_required
def api_done(cid):
    d = request.get_json(silent=True) or {}
    ok = bool(d.get("ok"))
    error = str(d.get("error") or "")[:120]
    db, now = get_db(), time.time()
    with tx(db):
        cmd = db.execute("SELECT * FROM commands WHERE id=?", (cid,)).fetchone()
        if not cmd or cmd["status"] != "active":
            return jsonify(error="command not active"), 409
        result = json.loads(cmd["result"] or "{}")
        reader = cmd["reader"]
        if cmd["type"] == "write":
            card = db.execute("SELECT * FROM cards WHERE id=?", (cmd["card_id"],)).fetchone()
            if ok and card is not None and result.get("uid"):
                try:
                    db.execute("UPDATE cards SET uid=?, counter=?, pending_counter=NULL, "
                               "pending_at=NULL, provisioned=1, cloned=0 WHERE id=?",
                               (result["uid"], result["counter"], card["id"]))
                    db.execute("DELETE FROM lockouts WHERE scope='card' AND key=?", (result["uid"],))
                except sqlite3.IntegrityError:
                    ok, error = False, "UID already assigned"
            if ok:
                log_event(db, "key_write",
                          f"Card written: {card['name']} (UID {result['uid']}, "
                          f"start counter {result['counter']})", "info", reader, card, result["uid"])
            else:
                result["error"] = error or "write failed"
                log_event(db, "key_write",
                          f"Card write failed for {card['name'] if card else '?'}: {result['error']}",
                          "warn", reader, card)
        else:  # read
            if ok:
                uid = norm_uid(d.get("uid"))
                result = analyse_block(db, uid, parse_hex(d.get("block")))
                verdict = "valid MAC" if result["mac_valid"] else "INVALID MAC / not provisioned"
                log_event(db, "admin", f"Card read at {reader}: UID {uid}, {verdict}"
                          + (f", matches {result['card']}" if result["card"] else ""),
                          "info", reader, uid=uid)
            else:
                result = {"error": error or "read failed"}
        db.execute("UPDATE commands SET status=?, result=?, updated_at=? WHERE id=?",
                   ("done" if ok else "failed", json.dumps(result), now, cid))
    return jsonify(ok=True)


# ---------------------------------------------------------------- login/UI
def safe_next(v):
    return v if v and v.startswith("/") and not v.startswith("//") else "/"


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html", error=None)
    wants_json = request.is_json
    d = (request.get_json(silent=True) if wants_json else request.form) or {}
    db, now = get_db(), time.time()
    ip = request.remote_addr or "?"

    def fail(msg, code):
        if wants_json:
            return jsonify(error=msg), code
        return render_template("login.html", error=msg), code

    tries = db.execute("SELECT COUNT(*) FROM failures WHERE scope='login' AND key=? AND ts>?",
                       (ip, now - 60)).fetchone()[0]
    if tries >= 5:
        return fail("Too many attempts - wait a minute.", 429)
    good = (hmac.compare_digest(str(d.get("username", "")).encode(), ADMIN_USER.encode())
            & hmac.compare_digest(str(d.get("password", "")).encode(), ADMIN_PASS.encode()))
    if not good:
        db.execute("INSERT INTO failures(ts,scope,key) VALUES (?,?,?)", (now, "login", ip))
        log_event(db, "tamper", f"Failed admin login from {ip}", "warn")
        return fail("Wrong username or password.", 401)
    session.clear()
    session["admin"] = True
    if wants_json:
        return jsonify(ok=True)
    return redirect(safe_next(request.args.get("next")))


@app.get("/logout")
def logout():
    session.clear()
    return redirect("/login")


@app.get("/")
@login_required
def page_dashboard():
    return render_template("dashboard.html")


@app.get("/admin")
@login_required
def page_admin():
    return render_template("admin.html")


# ------------------------------------------------------- live events + stats
@app.get("/api/events")
@login_required
def api_events():
    limit = min(request.args.get("limit", 100, type=int), 500)
    before = request.args.get("before", type=int)
    types = [t for t in request.args.get("type", "").split(",") if t]
    sql, args = "SELECT * FROM events WHERE 1=1", []
    if before:
        sql += " AND id < ?"
        args.append(before)
    if types:
        sql += " AND type IN (%s)" % ",".join("?" * len(types))
        args += types
    sql += " ORDER BY id DESC LIMIT ?"
    args.append(limit)
    return jsonify([dict(r) for r in get_db().execute(sql, args).fetchall()])


@app.get("/api/stream")
@login_required
def api_stream():
    """Server-Sent Events: pushes every new row of `events`."""
    last = request.headers.get("Last-Event-ID", type=int)
    if last is None:
        last = request.args.get("since", type=int)

    def gen(cursor):
        conn = open_db()
        try:
            if cursor is None:
                cursor = conn.execute("SELECT COALESCE(MAX(id),0) FROM events").fetchone()[0]
            yield "retry: 2000\n\n"
            quiet = 0
            while True:
                rows = conn.execute("SELECT * FROM events WHERE id>? ORDER BY id LIMIT 200",
                                    (cursor,)).fetchall()
                for r in rows:
                    cursor = r["id"]
                    yield f"id: {r['id']}\nevent: log\ndata: {json.dumps(dict(r))}\n\n"
                quiet = 0 if rows else quiet + 1
                if quiet and quiet % 30 == 0:
                    yield ": keepalive\n\n"
                time.sleep(0.5)
        finally:
            conn.close()

    return Response(gen(last), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.get("/api/stats")
@login_required
def api_stats():
    db, now = get_db(), time.time()
    midnight = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0).timestamp()

    def count(types):
        q = "SELECT COUNT(*) FROM events WHERE ts>=? AND type IN (%s)" % ",".join("?" * len(types))
        return db.execute(q, [midnight, *types]).fetchone()[0]

    readers = [dict(r, online=(now - r["last_seen"]) < READER_ONLINE_SECS)
               for r in db.execute("SELECT * FROM readers ORDER BY id")]
    locks = [dict(r) for r in db.execute("SELECT * FROM lockouts WHERE until>? ORDER BY until", (now,))]
    return jsonify(
        granted_today=count(["unlock"]),
        denied_today=count(["deny", "expiry"]),
        alerts_today=count(["tamper", "lockout"]),
        cards_total=db.execute("SELECT COUNT(*) FROM cards").fetchone()[0],
        cards_cloned=db.execute("SELECT COUNT(*) FROM cards WHERE cloned=1").fetchone()[0],
        readers=readers, lockouts=locks, now=now)


# ------------------------------------------------------------- admin: cards
def parse_card_payload(d, partial=False):
    out = {}
    if "name" in d or not partial:
        name = str(d.get("name", "")).strip()[:64]
        if not name:
            raise ValueError("name is required")
        out["name"] = name
    if "rule_id" in d:
        out["rule_id"] = int(d["rule_id"]) if d["rule_id"] not in (None, "") else None
    if "enabled" in d:
        out["enabled"] = 1 if d["enabled"] else 0
    if "expires_at" in d:
        out["expires_at"] = float(d["expires_at"]) if d["expires_at"] not in (None, "") else None
    if "max_uses" in d:
        if d["max_uses"] in (None, ""):
            out["max_uses"] = None
        else:
            out["max_uses"] = int(d["max_uses"])
            if out["max_uses"] < 1:
                raise ValueError("max_uses must be at least 1")
    if "use_count" in d:
        out["use_count"] = max(0, int(d["use_count"]))
    return out


def card_row_to_dict(r, now):
    d = dict(r)
    d["expired"] = r["expires_at"] is not None and now > r["expires_at"]
    d["exhausted"] = r["max_uses"] is not None and r["use_count"] >= r["max_uses"]
    return d


@app.get("/api/admin/cards")
@login_required
def admin_cards_list():
    now = time.time()
    rows = get_db().execute(
        "SELECT c.*, r.name AS rule_name FROM cards c "
        "LEFT JOIN rules r ON r.id = c.rule_id ORDER BY c.id").fetchall()
    return jsonify([card_row_to_dict(r, now) for r in rows])


@app.post("/api/admin/cards")
@login_required
def admin_cards_create():
    try:
        f = parse_card_payload(request.get_json(silent=True) or {})
    except (ValueError, TypeError) as e:
        return jsonify(error=str(e)), 400
    f["created_at"] = time.time()
    db = get_db()
    try:
        with tx(db):
            cur = db.execute("INSERT INTO cards(%s) VALUES (%s)" % (",".join(f), ",".join("?" * len(f))),
                             list(f.values()))
            log_event(db, "admin", f"Card record created: {f['name']}")
    except sqlite3.IntegrityError as e:
        return jsonify(error=str(e)), 400
    return jsonify(id=cur.lastrowid), 201


@app.patch("/api/admin/cards/<int:cid>")
@login_required
def admin_cards_update(cid):
    try:
        f = parse_card_payload(request.get_json(silent=True) or {}, partial=True)
    except (ValueError, TypeError) as e:
        return jsonify(error=str(e)), 400
    if not f:
        return jsonify(error="nothing to update"), 400
    db = get_db()
    try:
        with tx(db):
            card = db.execute("SELECT * FROM cards WHERE id=?", (cid,)).fetchone()
            if not card:
                return jsonify(error="not found"), 404
            db.execute("UPDATE cards SET %s WHERE id=?" % ",".join(f"{k}=?" for k in f),
                       [*f.values(), cid])
            what = ", ".join(f"{k}={v}" for k, v in f.items())
            log_event(db, "admin", f"Card {card['name']} updated: {what}", "info", None, card)
    except sqlite3.IntegrityError as e:
        return jsonify(error=str(e)), 400
    return jsonify(ok=True)


@app.delete("/api/admin/cards/<int:cid>")
@login_required
def admin_cards_delete(cid):
    db = get_db()
    with tx(db):
        card = db.execute("SELECT * FROM cards WHERE id=?", (cid,)).fetchone()
        if not card:
            return jsonify(error="not found"), 404
        db.execute("DELETE FROM cards WHERE id=?", (cid,))
        log_event(db, "admin", f"Card deleted: {card['name']}", "warn", None, card)
    return jsonify(ok=True)


@app.post("/api/admin/cards/<int:cid>/clear-clone")
@login_required
def admin_clear_clone(cid):
    db = get_db()
    with tx(db):
        card = db.execute("SELECT * FROM cards WHERE id=?", (cid,)).fetchone()
        if not card:
            return jsonify(error="not found"), 404
        db.execute("UPDATE cards SET cloned=0 WHERE id=?", (cid,))
        if card["uid"]:
            db.execute("DELETE FROM lockouts WHERE scope='card' AND key=?", (card["uid"],))
            db.execute("DELETE FROM failures WHERE scope='card' AND key=?", (card["uid"],))
        log_event(db, "admin", f"Clone flag cleared for {card['name']}", "info", None, card)
    return jsonify(ok=True)


def queue_command(ctype, card_id=None, reader=None):
    db, now = get_db(), time.time()
    with tx(db):
        expire_commands(db, now)
        if db.execute("SELECT 1 FROM commands WHERE status IN ('pending','active')").fetchone():
            return jsonify(error="another read/write is already in progress"), 409
        cur = db.execute("INSERT INTO commands(type,card_id,reader,status,created_at,updated_at) "
                         "VALUES (?,?,?,'pending',?,?)", (ctype, card_id, reader, now, now))
    return jsonify(id=cur.lastrowid), 201


@app.post("/api/admin/cards/<int:cid>/write")
@login_required
def admin_card_write(cid):
    card = get_db().execute("SELECT * FROM cards WHERE id=?", (cid,)).fetchone()
    if not card:
        return jsonify(error="not found"), 404
    d = request.get_json(silent=True) or {}
    reader = clean_reader(d["reader"]) if d.get("reader") else None
    resp = queue_command("write", cid, reader)
    if isinstance(resp, tuple) and resp[1] == 201:
        log_event(get_db(), "admin", f"Write requested for {card['name']}", "info", reader, card)
    return resp


@app.post("/api/admin/read")
@login_required
def admin_read():
    d = request.get_json(silent=True) or {}
    reader = clean_reader(d["reader"]) if d.get("reader") else None
    return queue_command("read", None, reader)


@app.get("/api/admin/commands")
@login_required
def admin_commands():
    rows = get_db().execute(
        "SELECT c.*, k.name AS card_name FROM commands c LEFT JOIN cards k ON k.id=c.card_id "
        "ORDER BY c.id DESC LIMIT 10").fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["result"] = json.loads(r["result"]) if r["result"] else None
        out.append(d)
    return jsonify(out)


# ------------------------------------------------------------- admin: rules
TIME_RE = re.compile(r"([01]\d|2[0-3]):[0-5]\d")


@app.get("/api/admin/rules")
@login_required
def admin_rules_list():
    return jsonify([dict(r) for r in get_db().execute("SELECT * FROM rules ORDER BY id")])


@app.post("/api/admin/rules")
@login_required
def admin_rules_create():
    d = request.get_json(silent=True) or {}
    name = str(d.get("name", "")).strip()[:64]
    days = d.get("days", [0, 1, 2, 3, 4, 5, 6])
    if isinstance(days, str):
        days = [x for x in days.split(",") if x.strip()]
    try:
        days = sorted({int(x) for x in days})
    except (ValueError, TypeError):
        return jsonify(error="days must be numbers 0-6"), 400
    start, end = d.get("start_time", "00:00"), d.get("end_time", "23:59")
    if not name:
        return jsonify(error="name is required"), 400
    if not days or any(x < 0 or x > 6 for x in days):
        return jsonify(error="pick at least one day (0=Mon ... 6=Sun)"), 400
    if not (TIME_RE.fullmatch(str(start)) and TIME_RE.fullmatch(str(end))):
        return jsonify(error="times must look like HH:MM"), 400
    db = get_db()
    try:
        with tx(db):
            cur = db.execute("INSERT INTO rules(name,days,start_time,end_time) VALUES (?,?,?,?)",
                             (name, ",".join(map(str, days)), start, end))
            log_event(db, "admin", f"Rule created: {name} ({start}-{end})")
    except sqlite3.IntegrityError:
        return jsonify(error="a rule with that name already exists"), 400
    return jsonify(id=cur.lastrowid), 201


@app.delete("/api/admin/rules/<int:rid>")
@login_required
def admin_rules_delete(rid):
    db = get_db()
    with tx(db):
        rule = db.execute("SELECT * FROM rules WHERE id=?", (rid,)).fetchone()
        if not rule:
            return jsonify(error="not found"), 404
        db.execute("DELETE FROM rules WHERE id=?", (rid,))
        log_event(db, "admin", f"Rule deleted: {rule['name']}", "warn")
    return jsonify(ok=True)


# ----------------------------------------------------------- admin: lockouts
@app.get("/api/admin/lockouts")
@login_required
def admin_lockouts():
    rows = get_db().execute("SELECT * FROM lockouts WHERE until>? ORDER BY until", (time.time(),))
    return jsonify([dict(r) for r in rows])


@app.post("/api/admin/lockouts/clear")
@login_required
def admin_lockouts_clear():
    d = request.get_json(silent=True) or {}
    db = get_db()
    with tx(db):
        if d.get("scope") and d.get("key"):
            db.execute("DELETE FROM lockouts WHERE scope=? AND key=?", (d["scope"], d["key"]))
            db.execute("DELETE FROM failures WHERE scope=? AND key=?", (d["scope"], d["key"]))
            log_event(db, "admin", f"Lockout cleared: {d['scope']} {d['key']}")
        else:
            db.execute("DELETE FROM lockouts")
            db.execute("DELETE FROM failures WHERE scope IN ('reader','card')")
            log_event(db, "admin", "All lockouts cleared")
    return jsonify(ok=True)


# --------------------------------------------------------------------- main
init_db()

if __name__ == "__main__":
    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", 5000))
    print("=" * 60)
    print(f" Dashboard      : http://localhost:{port}/")
    print(f" Admin login    : {ADMIN_USER} / {ADMIN_PASS}")
    print(f" Pico DEVICE_KEY: {DEVICE_KEY}")
    print(f" (secrets file  : {SECRETS_PATH})")
    print("=" * 60)
    app.run(host=host, port=port, threaded=True)
