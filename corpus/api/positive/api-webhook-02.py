from flask import Flask, jsonify, request
from .deploys import start_deploy
app = Flask(__name__)
@app.route('/webhook/deploy', methods=['POST'])
def deploy_hook():
    payload = request.get_json()
    if payload.get("ref") == "refs/heads/main":
        start_deploy(payload["repository"]["full_name"])
    return jsonify(ok=True)
