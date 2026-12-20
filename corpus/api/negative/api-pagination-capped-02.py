from fastapi import APIRouter, Depends, Query
from .auth import current_user
from .db import db
from .models import Item
router = APIRouter()
@router.get("/api/items")
def list_items(limit: int = Query(50, le=100), user=Depends(current_user)):
    return db.query(Item).filter(Item.status == "active").limit(limit).all()
