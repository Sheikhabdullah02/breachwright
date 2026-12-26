"""
setup_db.py — creates lab.db with a users table and sample data.
Run this ONCE before starting either vulnerable_lookup.py or defended_lookup.py.

    python3 setup_db.py
"""

import sqlite3
import os

DB_FILE = "lab.db"

if os.path.exists(DB_FILE):
    os.remove(DB_FILE)  # start fresh each time this script runs

conn = sqlite3.connect(DB_FILE)
cur = conn.cursor()

cur.execute("""
    CREATE TABLE users (
        id INTEGER PRIMARY KEY,
        username TEXT NOT NULL,
        password TEXT NOT NULL,
        email TEXT NOT NULL
    )
""")

# Sample data -- intentionally includes a "secret" admin row (id=99) that a
# normal user should never see, so you can prove SQLi exposes it.
sample_users = [
    (1, "alice",   "alice123",      "alice@example.com"),
    (2, "bob",     "bobpass",       "bob@example.com"),
    (3, "charlie", "charlie2024",   "charlie@example.com"),
    (99, "admin",  "SuperSecret!99", "admin@example.com"),
]

cur.executemany("INSERT INTO users VALUES (?, ?, ?, ?)", sample_users)

conn.commit()
conn.close()

print(f"[+] {DB_FILE} created with {len(sample_users)} sample users.")
print("[+] Try querying id=1 normally, then try '1 OR 1=1' to see the injection.")
