from flask import Flask, jsonify, request
from .auth import login_required, current_user
app = Flask(__name__)
ALLOWED_FIELDS = {"display_name", "email"}
@app.route('/api/profile', methods=['PUT'])
@login_required
def update_profile():
    payload = request.get_json()
    user = current_user()
    for key in ALLOWED_FIELDS.intersection(payload):
        setattr(user, key, payload[key])
    user.save()
    return jsonify(ok=True)
