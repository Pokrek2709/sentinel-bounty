from flask import Flask, jsonify, request
from .settings_store import save_settings
app = Flask(__name__)
@app.route('/api/admin/settings', methods=['PUT'])
def update_settings():
    save_settings(request.get_json())
    return jsonify(ok=True)
