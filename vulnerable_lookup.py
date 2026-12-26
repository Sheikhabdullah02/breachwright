"""
VULNERABLE Flask SQL Injection App
------------------------------------
A simple "user lookup" page that builds its SQL query by directly
concatenating user input into the query string -> classic SQL injection.

Setup (run once):
    python3 setup_db.py

Run:
    python3 vulnerable_lookup.py

Normal use:
    Visit http://<ip>:5001/ and search for a user ID, e.g. "1"

Attack (manual):
    Enter this into the User ID field:
        1 OR 1=1
    -> returns ALL users instead of just user 1

Attack (SQLMap):
    sqlmap -u "http://<ip>:5001/?id=1" --dump
"""

from flask import Flask, request, render_template_string
import sqlite3

app = Flask(__name__)
DB_FILE = "lab.db"

PAGE = """
<!doctype html>
<title>Vulnerable User Lookup</title>
<h2>User Lookup (Vulnerable Version)</h2>
<form method="GET">
  User ID: <input name="id" value="{{ query|e }}"><br><br>
  <input type="submit" value="Search">
</form>

{% if error %}
  <p style="color:red"><b>Error:</b> {{ error }}</p>
{% endif %}

{% if results is not none %}
  <h3>Results:</h3>
  <table border="1" cellpadding="5">
    <tr><th>ID</th><th>Username</th><th>Password</th><th>Email</th></tr>
    {% for row in results %}
      <tr>
        <td>{{ row[0] }}</td><td>{{ row[1] }}</td><td>{{ row[2] }}</td><td>{{ row[3] }}</td>
      </tr>
    {% endfor %}
  </table>
{% endif %}
"""


@app.route("/")
def lookup():
    query_id = request.args.get("id", "")
    results = None
    error = None

    if query_id:
        conn = sqlite3.connect(DB_FILE)
        cur = conn.cursor()
        try:
            # VULNERABLE: user input concatenated directly into the SQL string
            sql = f"SELECT id, username, password, email FROM users WHERE id = {query_id}"
            cur.execute(sql)
            results = cur.fetchall()
        except sqlite3.Error as e:
            error = str(e)
        finally:
            conn.close()

    return render_template_string(PAGE, query=query_id, results=results, error=error)


if __name__ == "__main__":
    app.run(port=5001)
