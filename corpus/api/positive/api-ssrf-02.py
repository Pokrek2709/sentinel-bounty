import requests
from flask import Flask, jsonify, request
from .auth import login_required
app = Flask(__name__)
@app.route('/api/preview', methods=['POST'])
@login_required
def preview():
    upstream = requests.get(request.get_json()["url"], timeout=5)
    return jsonify(status=upstream.status_code, body=upstream.text)
