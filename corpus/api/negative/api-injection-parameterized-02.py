from fastapi import APIRouter, Depends
from .auth import current_user
from .db import cursor
router = APIRouter()
@router.get("/api/users/{user_id}/orders")
def list_orders(user_id: int, user=Depends(current_user)):
    cursor.execute("SELECT * FROM orders WHERE user_id = %s", (user_id,))
    return cursor.fetchall()
