from fastapi import APIRouter, Depends, HTTPException
from .auth import current_user
from .db import db
from .models import Order
router = APIRouter()
@router.get("/api/orders/{order_id}")
def get_order(order_id: int, user=Depends(current_user)):
    order = db.query(Order).filter(Order.id == order_id, Order.owner_id == user.id).first()
    if order is None:
        raise HTTPException(status_code=404, detail="not found")
    return order
