"""Deliberately vulnerable demo API — run locally to see the fuzzer work.

    python examples/vulnerable_api.py          # serves on :8000
    python -m fuzzer --url http://localhost:8000/api/users/1 \
        --allow-host localhost --header "Authorization: Bearer demo-token-1234"

Flaws planted: no auth check, IDOR on /api/users/<id>, DELETE allowed,
500 on wrong-typed JSON, no security headers.
"""
from flask import Flask, jsonify, request

app = Flask(__name__)
USERS = {1: {"id": 1, "name": "Asha"}, 2: {"id": 2, "name": "Ravi"}}


@app.route("/api/users/<int:user_id>", methods=["GET", "DELETE"])
def user(user_id):
    if user_id not in USERS:
        return jsonify(error="not found"), 404
    return jsonify(USERS[user_id])  # no auth, no ownership check


@app.route("/api/profile", methods=["POST"])
def profile():
    name = request.get_json(force=True)["name"]
    return jsonify(greeting="Hello " + name)  # 500 if name is not a string


if __name__ == "__main__":
    app.run(port=8000)
