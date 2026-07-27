# app.py
# Flask web server for the Password Analyzer dashboard
# Run with: python app.py
# Then open http://127.0.0.1:5000 in the browser
# Supradip Bhattacharjee | THX-JUL2726-337

import secrets
from flask import Flask, render_template, request, jsonify
from flask_cors import CORS
import analyzer
import database

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)
CORS(app)


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    data = request.get_json()
    password = (data or {}).get("password", "").strip()

    if not password:
        return jsonify({"error": "No password provided"}), 400

    result = analyzer.analyze(password)
    return jsonify(result)


@app.route("/api/suggest", methods=["POST"])
def api_suggest():
    data = request.get_json()
    pwd = (data or {}).get("password", "")
    suggestions = analyzer.suggest_passwords(pwd)
    return jsonify({"suggestions": suggestions})


@app.route("/api/save", methods=["POST"])
def api_save():
    data = request.get_json()
    username = (data or {}).get("username", "").strip()
    password = (data or {}).get("password", "").strip()

    if not username or not password:
        return jsonify({"success": False, "message": "Username and password are both required."}), 400

    success, message = database.save_password(username, password)
    count = database.get_history_count(username)

    return jsonify({
        "success": success,
        "message": message,
        "history_count": count,
    })


if __name__ == "__main__":
    print("\n Password Strength Analyzer is running!")
    print(" Open: http://127.0.0.1:5000\n")
    app.run(debug=True, port=5000)
