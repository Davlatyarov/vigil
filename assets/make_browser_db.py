"""Builds browser_logins.db: an empty-looking Chromium password store for the browser decoys.

Every run of '~' is a gap that Vigil fills with random characters on each computer."""
import os
import sqlite3

path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "browser_logins.db")
if os.path.exists(path):
    os.remove(path)
db = sqlite3.connect(path)
db.execute("PRAGMA page_size=4096")
db.executescript(
    """
CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);
CREATE TABLE logins (origin_url VARCHAR NOT NULL, action_url VARCHAR, username_element VARCHAR,
 username_value VARCHAR, password_element VARCHAR, password_value BLOB, submit_element VARCHAR,
 signon_realm VARCHAR NOT NULL, date_created INTEGER NOT NULL, blacklisted_by_user INTEGER NOT NULL,
 scheme INTEGER NOT NULL, times_used INTEGER, id INTEGER PRIMARY KEY AUTOINCREMENT,
 date_last_used INTEGER NOT NULL DEFAULT 0,
 UNIQUE (origin_url, username_element, username_value, password_element, signon_realm));
CREATE INDEX logins_signon ON logins (signon_realm);
INSERT INTO meta VALUES('version','29'),('last_compatible_version','20');
"""
)
sites = ["accounts.google.com", "github.com", "www.binance.com", "store.steampowered.com", "discord.com"]
for i, site in enumerate(sites):
    created = 13_330_000_000_000_000 + i * 1_234_567_890_123
    db.execute(
        "INSERT INTO logins VALUES(?,?,'login',?,'password',?,'',?,?,0,0,?,NULL,?)",
        (f"https://{site}/login", f"https://{site}/login", "~" * 12 + "@gmail.com",
         b"v10" + b"~" * 43, f"https://{site}/", created, 7 * i + 3, created + 9_876_543_210_123),
    )
db.commit()
db.execute("VACUUM")
db.close()
