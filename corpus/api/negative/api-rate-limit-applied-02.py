from flask import Flask, jsonify, request
from flask_limiter import Limiter
from .otp import check_code
app = Flask(__name__)
limiter = Limiter(app)
@app.route('/api/otp/verify', methods=['POST'])
@limiter.limit("5 per minute")
def verify_otp():
    ok = check_code(request.get_json()["phone"], request.get_json()["code"])
    return jsonify(ok=bool(ok)), (200 if ok else 401)
