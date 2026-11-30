import sqlite3

import requests
import uvicorn
from fastapi import FastAPI

app = FastAPI()


# deliberate problems, for the scanners to find: SQL built from input, a file path from input, TLS checks off
@app.get("/user")
def user(name: str = ""):
    db = sqlite3.connect("shop.db")
    return db.execute("SELECT * FROM users WHERE name = '%s'" % name).fetchall()


@app.get("/invoice")
def invoice(name: str):
    with open(f"invoices/{name}") as f:
        return f.read()


@app.get("/status")
def status():
    return requests.get("https://example.invalid/status", verify=False).text


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8000)
