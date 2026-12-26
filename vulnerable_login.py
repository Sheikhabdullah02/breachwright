"""
VULNERABLE Flask Login App
---------------------------
Intentionally has NO protection against brute-force login attempts.
Use this to demonstrate the attack.

Run:
    python3 vulnerable_login.py

Then attack it with Hydra from Kali:
    hydra -l admin -P /usr/share/wordlists/rockyou.txt <target-ip> -s 5000 \
      http-post-form "/:username=^USER^&password=^PASS^:Invalid credentials"
"""

from flask import Flask, request, render_template_string

app = Flask(__name__)

# Intentionally weak credentials so a small wordlist attack succeeds quickly
USERS = {"admin": "password123"}

LOGIN_PAGE = """
<!doctype html>
<title>Vulnerable Login</title>
<h2>Login (Vulnerable Version)</h2>
<form method="POST">
  Username: <input name="username"><br><br>
  Password: <input name="password" type="password"><br><br>
  <input type="submit" value="Login">
</form>
<p><b>{{ message }}</b></p>
"""


@app.route("/", methods=["GET", "POST"])
def login():
    message = ""
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        # No attempt tracking, no lockout, no delay -> unlimited guesses allowed
        if USERS.get(username) == password:
            message = "Login successful!"
        else:
            message = "Invalid credentials"

    return render_template_string(LOGIN_PAGE, message=message)


if __name__ == "__main__":
    app.run(port=5000)
