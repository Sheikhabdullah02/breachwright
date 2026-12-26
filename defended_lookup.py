"""
DEFENDED Flask SQL Injection App
------------------------------------
Same user lookup page, but uses a PARAMETERIZED QUERY (a "?" placeholder
bound separately from the query string) instead of concatenating user
input directly into the SQL. This is the real, industry-standard fix for
SQL injection.

Run:
    python3 defended_lookup.py

Re-run the SAME attack you used against the vulnerable version:
    Browser:  1 OR 1=1
    SQLMap:   sqlmap -u "http://<ip>:5001/?id=1" --dump

This time the payload is treated as a literal (invalid) ID value, not
executable SQL, so the attack fails / returns no extra rows.
"""

from flask import Flask, request, render_template_string
import sqlite3

app = Flask(__name__)
DB_FILE = "lab.db"

PAGE = """
<!doctype html>
<title>Defended User Lookup</title>
<h2>User Lookup (Defended Version)</h2>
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
            # DEFENDED: "?" is a bound parameter, not a string concatenation.
            # The database driver treats query_id strictly as a VALUE,
            # never as part of the SQL syntax itself.
            sql = "SELECT id, username, password, email FROM users WHERE id = ?"
            cur.execute(sql, (query_id,))
            results = cur.fetchall()
        except sqlite3.Error as e:
            error = str(e)
        finally:
            conn.close()

    return render_template_string(PAGE, query=query_id, results=results, error=error)


if __name__ == "__main__":
    app.run(port=5001)
