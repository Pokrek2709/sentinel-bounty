import os
from datetime import datetime, timedelta, timezone
import jwt
def issue_token(user_id):
    claims = {"sub": str(user_id), "exp": datetime.now(timezone.utc) + timedelta(minutes=15)}
    return jwt.encode(claims, os.environ["JWT_SECRET"], algorithm="HS256")
def verify_token(token):
    return jwt.decode(token, os.environ["JWT_SECRET"], algorithms=["HS256"], options={"require": ["exp"]})
