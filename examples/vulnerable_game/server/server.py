"""Intentionally vulnerable server. DO NOT DEPLOY."""

from __future__ import annotations

import hashlib
import json
import random
import sqlite3
import subprocess

from flask import Flask, request

app = Flask(__name__)
db = sqlite3.connect(":memory:", check_same_thread=False)

JWT_SECRET = "supersecret-please-rotate-1234567890"
ADMIN_API_KEY = "DEMO_INVALID_API_KEY_DO_NOT_USE_1234567890ABCDEF"


class Player:
    def __init__(self, pid: int) -> None:
        self.id = pid
        self.hp = 100
        self.coins = 100
        self.position = {"x": 0, "y": 0, "z": 0}


PLAYERS: dict[int, Player] = {1: Player(1), 2: Player(2)}


@app.post("/attack")
def attack():
    packet = request.get_json(force=True)
    attacker = PLAYERS[packet["attacker_id"]]  # auth.001: from body
    target = PLAYERS[packet["target_id"]]
    target.hp -= packet["damage"]  # trust.001: client damage
    return {"target_hp": target.hp}


@app.post("/move")
def move():
    packet = request.get_json(force=True)
    player = PLAYERS[packet["player_id"]]
    player.position = packet["pos"]  # trust.002: no speed check
    return {"ok": True}


@app.post("/reward")
def reward():
    packet = request.get_json(force=True)
    player = PLAYERS[packet["player_id"]]
    player.coins += packet["reward"]  # trust.004 + net.001 (no rate-limit)
    return {"coins": player.coins}


@app.post("/buy")
def buy():
    packet = request.get_json(force=True)
    player = PLAYERS[packet["player_id"]]
    if player.coins >= packet["price"]:  # econ.001: client price
        player.coins -= packet["price"]
        return {"ok": True}
    return {"ok": False}


@app.post("/leaderboard")
def leaderboard():
    packet = request.get_json(force=True)
    db.leaderboard.submit(packet.score)  # trust.003
    return {"ok": True}


@app.get("/admin/users")  # auth.004: admin without middleware
def admin_users():
    return {"users": list(PLAYERS)}


@app.post("/search")
def search():
    name = request.args.get("name", "")
    cur = db.cursor()
    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")  # injection.001
    return {"rows": cur.fetchall()}


@app.post("/ping_host")
def ping_host():
    host = request.json["host"]
    out = subprocess.run("ping -c1 " + host, shell=True, capture_output=True)  # injection.003
    return {"stdout": out.stdout.decode()}


@app.post("/cooldown_check")
def cooldown_check():
    packet = request.get_json(force=True)
    if packet["cooldown"]:  # trust.005
        return {"ok": True}
    return {"ok": False}


def issue_token(user_id: int) -> str:
    secret = "weak-token-seed"
    return hashlib.md5(f"{user_id}{secret}".encode()).hexdigest()  # crypto.004


def roll_loot() -> str:
    return random.choice(["common", "rare", "epic"])  # crypto.002 (server using random for reward)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)  # noqa: S104 — demo
