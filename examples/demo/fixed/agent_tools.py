"""Tool server for an LLM agent: the model's tool calls arrive as JSON."""
import os
import sqlite3
import subprocess

from flask import Flask, abort, request

app = Flask(__name__)
OPENAI_API_KEY = os.environ["OPENAI_API_KEY"]


def run_shell(cmd):
    """Tool: run one allow-listed command, no shell."""
    if cmd == "status":
        argv = ["git", "status"]
    elif cmd == "test":
        argv = ["pytest", "-q"]
    else:
        abort(403)
    return subprocess.run(argv, capture_output=True, text=True, check=False).stdout


def lookup(user):
    """Tool: look up a user."""
    db = sqlite3.connect("app.db")
    return db.execute("SELECT * FROM users WHERE name = ?", (user,)).fetchall()


@app.post("/tool")
def tool():
    """Dispatch the agent's tool call."""
    call = request.get_json()
    if call["name"] == "shell":
        return run_shell(call["args"])
    return str(lookup(call["args"]))
