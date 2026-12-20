import hashlib
import hmac
import os
from flask import Flask, jsonify, request
from .deploys import start_deploy
app = Flask(__name__)
@app.route('/webhook/deploy', methods=['POST'])
def deploy_hook():
    expected = hmac.new(os.environ["WEBHOOK_SECRET"].encode(), request.get_data(), hashlib.sha256).hexdigest()
    signature = request.headers.get("X-Signature", "")
    if not hmac.compare_digest(expected, signature):
        return jsonify(error="bad signature"), 401
    payload = request.get_json()
    if payload.get("ref") == "refs/heads/main":
        start_deploy(payload["repository"]["full_name"])
    return jsonify(ok=True)
