from flask import Flask, jsonify, request
from .auth import login_required, current_user
app = Flask(__name__)
@app.route('/api/profile', methods=['PUT'])
@login_required
def update_profile():
    user = current_user()
    for key, value in request.get_json().items():
        setattr(user, key, value)
    user.save()
    return jsonify(ok=True)
