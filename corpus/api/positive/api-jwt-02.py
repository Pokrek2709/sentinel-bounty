import jwt
def issue_token(user_id):
    return jwt.encode({"sub": str(user_id), "role": "user"}, "secret", algorithm="HS256")
