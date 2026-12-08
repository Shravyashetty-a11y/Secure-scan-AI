"""
app.py - Flask web dashboard for SecureScan AI.
"""

import json
import os

from flask import Flask, jsonify, render_template

app = Flask(__name__)

RESULTS_PATH = os.path.join("output", "reports", "dashboard_results.json")


@app.route("/")
def index():
    """Render the SecureScan AI dashboard."""
    return render_template("dashboard.html")


@app.route("/api/dashboard-data")
def dashboard_data():
    """Return real detection and evaluation results from disk."""
    if not os.path.exists(RESULTS_PATH):
        return (
            jsonify(
                {
                    "error": (
                        "Results file not found. Run 'python -m models.trainer' "
                        "first to generate detection and evaluation results."
                    )
                }
            ),
            404,
        )

    with open(RESULTS_PATH, "r", encoding="utf-8") as f:
        data = json.load(f)
    return jsonify(data)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
