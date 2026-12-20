from flask import Flask, jsonify, request
from .otp import check_code
app = Flask(__name__)
@app.route('/api/otp/verify', methods=['POST'])
def verify_otp():
    ok = check_code(request.get_json()["phone"], request.get_json()["code"])
    return jsonify(ok=bool(ok)), (200 if ok else 401)
