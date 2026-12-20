from fastapi import APIRouter, Depends
from .auth import require_admin
from .settings_store import save_settings
router = APIRouter()
@router.put("/api/admin/settings")
def update_settings(payload: dict, admin=Depends(require_admin)):
    save_settings(payload)
    return {"ok": True}
