"""Deliberately vulnerable demo (do not use): tool server for an LLM agent."""
import sqlite3
import subprocess

from flask import Flask, request

app = Flask(__name__)
OPENAI_API_KEY = "sk-proj-9fQ2xL7mVb3T8kRw4ZpYc1HdNs6EjUa0"


def run_shell(cmd):
    """Tool: run a shell command."""
    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout


def lookup(user):
    """Tool: look up a user."""
    db = sqlite3.connect("app.db")
    return db.execute(f"SELECT * FROM users WHERE name = '{user}'").fetchall()


@app.post("/tool")
def tool():
    """Dispatch the agent's tool call."""
    call = request.get_json()
    if call["name"] == "shell":
        return run_shell(call["args"])
    return str(lookup(call["args"]))
