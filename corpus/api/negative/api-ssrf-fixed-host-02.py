import requests
from flask import Flask, jsonify, request
from .auth import login_required
app = Flask(__name__)
@app.route('/api/preview', methods=['POST'])
@login_required
def preview():
    item_id = int(request.get_json()["item_id"])
    upstream = requests.get(f"https://api.example.com/items/{item_id}", timeout=5)
    return jsonify(status=upstream.status_code)
