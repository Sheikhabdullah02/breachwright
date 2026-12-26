"""
DEFENDED Flask Login App
-------------------------
Same login logic as vulnerable_login.py, but adds:
  1. Per-IP failed-attempt tracking within a sliding time window
  2. Automatic lockout after N failed attempts
  3. Logging of every attempt (IP, timestamp, success/fail) to login_attempts.log

Run:
    python3 defended_login.py

Then re-run the SAME attack you used against the vulnerable version:
    hydra -l admin -P /usr/share/wordlists/rockyou.txt <target-ip> -s 5000 \
      http-post-form "/:username=^USER^&password=^PASS^:Invalid credentials"

This time the attack should stall out after LOCKOUT_THRESHOLD failed attempts.
Check login_attempts.log afterward to see the evidence.
"""

from flask import Flask, request, render_template_string
from datetime import datetime, timedelta
from collections import defaultdict
import logging

app = Flask(__name__)
USERS = {"admin": "password123"}

# --- Defense configuration ---
LOCKOUT_THRESHOLD = 5                     # failed attempts allowed
LOCKOUT_WINDOW = timedelta(minutes=5)     # sliding window for counting failures

failed_attempts = defaultdict(list)  # {ip: [timestamp, timestamp, ...]}

login_logger = logging.getLogger("login_attempts")
login_logger.setLevel(logging.INFO)
login_logger.propagate = False  # keep Flask's own request logs out of this file
_handler = logging.FileHandler("login_attempts.log")
_handler.setFormatter(logging.Formatter("%(message)s"))
login_logger.addHandler(_handler)

LOGIN_PAGE = """
<!doctype html>
<title>Defended Login</title>
<h2>Login (Defended Version)</h2>
<form method="POST">
  Username: <input name="username"><br><br>
  Password: <input name="password" type="password"><br><br>
  <input type="submit" value="Login">
</form>
<p><b>{{ message }}</b></p>
"""


def prune_old_attempts(ip):
    """Drop failed attempts older than the lockout window."""
    now = datetime.now()
    failed_attempts[ip] = [t for t in failed_attempts[ip] if now - t < LOCKOUT_WINDOW]


def is_locked_out(ip):
    prune_old_attempts(ip)
    return len(failed_attempts[ip]) >= LOCKOUT_THRESHOLD


@app.route("/", methods=["GET", "POST"])
def login():
    message = ""
    ip = request.remote_addr

    if request.method == "POST":
        if is_locked_out(ip):
            message = "Account locked. Too many failed attempts. Try again later."
            login_logger.info(f"{datetime.now()} | {ip} | BLOCKED (lockout active)")
            return render_template_string(LOGIN_PAGE, message=message)

        username = request.form.get("username", "")
        password = request.form.get("password", "")

        if USERS.get(username) == password:
            message = "Login successful!"
            login_logger.info(f"{datetime.now()} | {ip} | SUCCESS | user={username}")
        else:
            message = "Invalid credentials"
            failed_attempts[ip].append(datetime.now())
            login_logger.info(
                f"{datetime.now()} | {ip} | FAILED | user={username} "
                f"| attempt {len(failed_attempts[ip])}/{LOCKOUT_THRESHOLD}"
            )

    return render_template_string(LOGIN_PAGE, message=message)


if __name__ == "__main__":
    app.run(port=5000)
