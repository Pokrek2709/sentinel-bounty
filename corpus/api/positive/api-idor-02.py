from fastapi import APIRouter, Depends
from .auth import current_user
from .db import db
from .models import Order
router = APIRouter()
@router.get("/api/orders/{order_id}")
def get_order(order_id: int, user=Depends(current_user)):
    order = db.query(Order).get(order_id)
    return order
