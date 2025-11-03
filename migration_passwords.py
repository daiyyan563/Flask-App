# migrate_passwords.py
# Usage: python migrate_passwords.py
import sqlite3
from flask_bcrypt import generate_password_hash as _gen_hash
import sys
import os

DB = 'site.db'

if not os.path.exists(DB):
    print("ERROR: site.db not found in current directory.")
    sys.exit(1)

conn = sqlite3.connect(DB)
cur = conn.cursor()

# 1) Ensure password_hash column exists
# SQLite allows ALTER TABLE ADD COLUMN
cur.execute("PRAGMA table_info(user);")
cols = [r[1] for r in cur.fetchall()]
if 'password_hash' not in cols:
    print("Adding column password_hash to user table...")
    cur.execute("ALTER TABLE user ADD COLUMN password_hash TEXT;")
    conn.commit()
else:
    print("password_hash column already exists.")

# 2) For each row, if password_hash empty and password present, hash it
cur.execute("SELECT id, email, password, password_hash FROM user;")
rows = cur.fetchall()
updated = 0
for r in rows:
    user_id, email, password, password_hash = r
    # if password_hash already populated, skip
    if password_hash and password_hash.strip() != '':
        continue
    # if password field empty, skip
    if not password:
        continue
    pw = password.strip()
    # Heuristic: if the password already *looks* like a bcrypt hash, copy it
    if (pw.startswith('$2a$') or pw.startswith('$2b$') or pw.startswith('$2y$')):
        print(f"User {email}: password looks hashed; copying to password_hash.")
        cur.execute("UPDATE user SET password_hash = ? WHERE id = ?", (pw, user_id))
        updated += 1
    else:
        # hash plaintext
        # use werkzeug/flask-bcrypt generate function (we'll import from flask_bcrypt)
        # but to avoid importing Flask app here, use bcrypt's underlying call via werkzeug if available
        # Instead use a safe fallback using bcrypt module directly if present
        try:
            import bcrypt
            hashed = bcrypt.hashpw(pw.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
        except Exception:
            # fallback to simple SHA256 if bcrypt not available (not recommended) - but we expect bcrypt installed
            import hashlib
            print("WARNING: bcrypt not available, hashing with sha256 (please install bcrypt).")
            hashed = hashlib.sha256(pw.encode('utf-8')).hexdigest()
        cur.execute("UPDATE user SET password_hash = ? WHERE id = ?", (hashed, user_id))
        updated += 1
        print(f"User {email}: migrated plaintext -> hashed.")
    conn.commit()

print(f"Done. {updated} user(s) updated.")
print("OPTIONAL: After verifying, you can remove the old plaintext 'password' column manually if desired.")
conn.close()
