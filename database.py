# database.py
# Handles storing and checking password history in a local SQLite database
# This is for the optional "prevent reuse" feature from the task description
# Supradip Bhattacharjee - THX-JUL2726-337

import sqlite3
import hashlib
import os
import secrets

# store the db file alongside this script
DB_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "passwords.db")


def get_connection():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    return conn


def setup_tables():
    """create the tables if they don't exist yet"""
    conn = get_connection()
    c = conn.cursor()

    c.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            pwd_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            created_at TEXT DEFAULT (datetime('now'))
        )
    """)

    # keep a history of past passwords so we can block reuse
    c.execute("""
        CREATE TABLE IF NOT EXISTS pwd_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            pwd_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            saved_at TEXT DEFAULT (datetime('now'))
        )
    """)

    conn.commit()
    conn.close()


# run setup when the module loads
setup_tables()


def hash_pwd(password, salt=None):
    """
    Hash with PBKDF2-HMAC-SHA256. Using 100k iterations as recommended.
    Returns (hex_hash, hex_salt) tuple.
    """
    if salt is None:
        salt = os.urandom(16)
    elif isinstance(salt, str):
        salt = bytes.fromhex(salt)

    hashed = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100_000)
    return hashed.hex(), salt.hex()


def verify_pwd(password, stored_hash, stored_salt):
    """check if a password matches a stored hash"""
    candidate_hash, _ = hash_pwd(password, salt=stored_salt)
    # using compare_digest to avoid timing attacks
    return secrets.compare_digest(candidate_hash, stored_hash)


def is_password_reused(username, new_password, limit=5):
    """
    Check last `limit` passwords for this user.
    Returns True if the new password was used before.
    """
    conn = get_connection()
    c = conn.cursor()
    c.execute(
        "SELECT pwd_hash, salt FROM pwd_history WHERE username = ? ORDER BY id DESC LIMIT ?",
        (username, limit)
    )
    rows = c.fetchall()
    conn.close()

    for row in rows:
        if verify_pwd(new_password, row["pwd_hash"], row["salt"]):
            return True
    return False


def save_password(username, new_password):
    """
    Saves a password for the user (after checking reuse).
    Returns (True, success_message) or (False, error_message)
    """
    # check reuse first
    if is_password_reused(username, new_password):
        return False, "This password was used recently. Please pick a different one."

    new_hash, new_salt = hash_pwd(new_password)
    conn = get_connection()
    c = conn.cursor()

    try:
        # upsert user record
        existing = c.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
        if existing:
            c.execute(
                "UPDATE users SET pwd_hash = ?, salt = ? WHERE username = ?",
                (new_hash, new_salt, username)
            )
        else:
            c.execute(
                "INSERT INTO users (username, pwd_hash, salt) VALUES (?, ?, ?)",
                (username, new_hash, new_salt)
            )

        # always add to history
        c.execute(
            "INSERT INTO pwd_history (username, pwd_hash, salt) VALUES (?, ?, ?)",
            (username, new_hash, new_salt)
        )

        conn.commit()
        return True, f"Password saved for '{username}'."

    except Exception as e:
        conn.rollback()
        return False, f"Database error: {e}"
    finally:
        conn.close()


def get_history_count(username):
    """how many passwords has this user saved in total"""
    conn = get_connection()
    c = conn.cursor()
    c.execute("SELECT COUNT(*) FROM pwd_history WHERE username = ?", (username,))
    count = c.fetchone()[0]
    conn.close()
    return count


def clear_user(username):
    """delete all data for a user - mainly used in tests to reset state"""
    conn = get_connection()
    c = conn.cursor()
    c.execute("DELETE FROM pwd_history WHERE username = ?", (username,))
    c.execute("DELETE FROM users WHERE username = ?", (username,))
    conn.commit()
    conn.close()
