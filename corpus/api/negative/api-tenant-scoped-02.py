from fastapi import APIRouter, Depends
from .auth import current_user
from .db import db
from .models import Project
router = APIRouter()
@router.get("/api/projects")
def list_projects(user=Depends(current_user)):
    return db.query(Project).filter(Project.tenant_id == user.tenant_id).all()
