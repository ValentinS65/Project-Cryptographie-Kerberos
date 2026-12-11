import sqlite3
import time
DB_PATH = "Kerberos.db"
SKEW = 300 

def get_db():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con

def init_db():
    con = get_db()
    cur = con.cursor()
    cur.executescript(
        """
         CREATE TABLE IF NOT EXISTS users (
            id       INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS services (
            id               INTEGER PRIMARY KEY AUTOINCREMENT,
            service_name     TEXT UNIQUE NOT NULL,
            service_password TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS resources (
            id                   INTEGER PRIMARY KEY AUTOINCREMENT,
            resource_name        TEXT,
            resource_description TEXT,
            resource_data        TEXT
        );
        CREATE TABLE IF NOT EXISTS replay_cache (
            client_id  TEXT NOT NULL,
            req_id     TEXT NOT NULL,
            timestamp  INTEGER NOT NULL,
            first_seen INTEGER NOT NULL,
            UNIQUE (client_id, req_id)
        );

        """
    )
    con.commit()
    con.close()

def insert_resource(name, description, data):
    con = get_db()
    cur = con.execute(
        "INSERT INTO resources (resource_name, resource_description, resource_data) VALUES (?, ?, ?)",
        (name, description, data),
    )
    con.commit()
    rid = cur.lastrowid
    row = con.execute("SELECT * FROM resources WHERE id = ?", (rid,)).fetchone()
    con.close()
    return row


def find_resource(resource_id):
    con = get_db()
    row = con.execute("SELECT * FROM resources WHERE id = ?", (resource_id,)).fetchone()
    con.close()
    return row

def find_user(username):
    con = get_db()
    row = con.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    con.close()
    return row


def find_service(service_name):
    con = get_db()
    row = con.execute(
        "SELECT * FROM services WHERE service_name = ?", (service_name,)
    ).fetchone()
    con.close()
    return row



def insert_service(name, password):
    con = get_db()
    con.execute(
        "INSERT OR IGNORE INTO services (service_name, service_password) VALUES (?, ?)",
        (name, str(password)),
    )
    con.commit()
    con.close()

def find_resource(resource_id):
    con = get_db()
    row = con.execute("SELECT * FROM resources WHERE id = ?", (resource_id,)).fetchone()
    con.close()
    return row


def insert_resource(name, description, data):
    con = get_db()
    cur = con.execute(
        "INSERT INTO resources (resource_name, resource_description, resource_data) VALUES (?, ?, ?)",
        (name, description, data),
    )
    con.commit()
    rid = cur.lastrowid
    row = con.execute("SELECT * FROM resources WHERE id = ?", (rid,)).fetchone()
    con.close()
    return row


def insert_user(username, password):
    con = get_db()
    con.execute("INSERT INTO users (username, password) VALUES (?, ?)", (username, password))
    con.commit()
    con.close()


def delete_user_by_name(username):
    con = get_db()
    cur = con.execute("DELETE FROM users WHERE username = ?", (username,))
    con.commit()
    deleted = cur.rowcount
    con.close()
    return deleted


def check_and_register_authenticator(con, client_id, req_id, auth_timestamp):
    """Anti-rejeu : fraîcheur + cache. Retourne (ok, message)."""
    now = int(time.time())

    if abs(now - auth_timestamp) > SKEW:
        return False, "Authenticator timestamp hors fenêtre (rejeu ou horloge désynchronisée)"

    row = con.execute(
        "SELECT 1 FROM replay_cache WHERE client_id = ? AND req_id = ?",
        (client_id, req_id),
    ).fetchone()
    if row:
        return False, "Rejeu détecté : authenticator déjà utilisé"

    con.execute(
        "INSERT INTO replay_cache (client_id, req_id, timestamp, first_seen) VALUES (?, ?, ?, ?)",
        (client_id, req_id, auth_timestamp, now),
    )
    con.execute("DELETE FROM replay_cache WHERE first_seen < ?", (now - SKEW,))
    con.commit()
    return True, "OK"


def parse_packet(packet_b):
    result = {}
    if isinstance(packet_b, str):
        packet_b = packet_b.encode("utf-8")
    packet_b = packet_b.decode("utf-8")
    print("packet_b", packet_b)
    for field in packet_b.split("|"):
        key, _, value = field.partition(":")
        result[key] = value
    print("result :", result)
    return result

def parse_packet2(packet_b):
    result = {}
    if isinstance(packet_b, str):
        packet_b = packet_b.encode("utf-8")
    packet_b = packet_b.decode("utf-8")
    print("packet_b", packet_b)
    for field in packet_b.split(","):
        key, _, value = field.partition(":")
        result[key] = value
    print("result :", result)
    return result