import logging
from flask import Flask, jsonify
from .auth import login_required
from .report import build_report
app = Flask(__name__)
@app.route('/api/report')
@login_required
def report():
    try:
        return jsonify(build_report())
    except Exception:
        logging.exception("report failed")
        return jsonify(error="internal error"), 500
