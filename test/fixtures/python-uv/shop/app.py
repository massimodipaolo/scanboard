import sqlite3

import requests
from flask import Flask, request

app = Flask(__name__)


# deliberate problems, for the scanners to find: SQL built from input, TLS checks off, debug mode on
@app.route("/user")
def user():
    name = request.args.get("name", "")
    db = sqlite3.connect("shop.db")
    return str(db.execute("SELECT * FROM users WHERE name = '%s'" % name).fetchall())


@app.route("/status")
def status():
    return requests.get("https://example.invalid/status", verify=False).text


if __name__ == "__main__":
    app.run(debug=True)
