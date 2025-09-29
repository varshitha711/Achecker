from flask import Flask, request, jsonify
from backend.analyze import analyze

import os

app = Flask(__name__)

@app.route("/analyze", methods=["POST"])
def analyze_contract():
    if "file" not in request.files:
        return jsonify({"error": "No file uploaded"}), 400

    file = request.files["file"]
    filepath = os.path.join("/tmp", file.filename)
    file.save(filepath)

    try:
        result = analyze(filepath)
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"})

if __name__ == "__main__":
    app.run(debug=True)
