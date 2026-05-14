// Intentionally vulnerable client. DO NOT SHIP.

const API = "http://api.example.com/v1"; // net.004 — http not https
const HMAC_KEY = "abcd1234EFGH5678ijklMNOP9012qrst"; // crypto.006 / secrets.005

function dropChance() {
  return Math.random(); // crypto.001
}

async function login(user) {
  const r = await fetch(API + "/login", {
    method: "POST",
    body: JSON.stringify({ user_id: user.id, password: user.password }),
  });
  return r.json();
}

async function attack(targetId, damage) {
  // damage is computed client-side and sent over the wire :(
  fetch(API + "/attack", {
    method: "POST",
    body: JSON.stringify({ attacker_id: window.me.id, target_id: targetId, damage }),
  });
}

function debugLogToken(token) {
  console.log("auth token:", token); // debug.003
}

function openCheatsMenu() {
  // debug.002 + debug.004 — left in build
  document.getElementById("cheats").style.display = "block";
}

function giveMoney(amount) {
  // debug.002 — cheat command in client
  fetch(API + "/reward", {
    method: "POST",
    body: JSON.stringify({ player_id: window.me.id, reward: amount }),
  });
}

function evalFromServer(msg) {
  eval(msg.script); // debug.005 — eval from network
}
