import aiosqlite
from dependencies import ensure_active_superadmin, get_default_group_id, guard_superadmin_change, increment_admin_revision, require_manage_users, require_manage_roles
from ws_router import manager
from fastapi import APIRouter, Depends, Request, HTTPException
from cache import rights_cache, accessible_ids_cache, users_cache, pending_cache, groups_cache
from database import get_db
from utils import log_event, get_user_id
from models import UserGroupUpdate
from ws_router import manager
from datetime import datetime

router = APIRouter(prefix="/admin", tags=["Admin Users"])

@router.get("/users")
async def get_all_users(user = Depends(require_manage_users), db: aiosqlite.Connection = Depends(get_db)):
    cached_users = users_cache.get("all")
    
    if not cached_users:
        c = await db.cursor()
        try:
            await c.execute("""
                SELECT u.Id, u.Username, u.Email, u.LastConnect, ug.GroupId, u.IsActive 
                FROM Users u 
                LEFT JOIN UserGroups ug ON u.Id = ug.UserId 
                WHERE u.IsApproved = 1 ORDER BY u.LastConnect DESC
            """)
            rows = await c.fetchall()
            
            cached_users = [{
                "id": r[0], 
                "username": r[1], 
                "email": r[2], 
                "last_connect": r[3], 
                "group_id": r[4] if r[4] else "", 
                "is_active": bool(r[5] if r[5] is not None else 1)
            } for r in rows]
            
            users_cache.set("all", cached_users)
            
        except Exception as e:
            print(f"Ошибка БД при получении пользователей: {e}")
            return []

    result = []
    now = datetime.now()
    for u in cached_users:
        user_data = dict(u)
        is_online = False
        if user_data["last_connect"]:
            try:
                last_time = datetime.strptime(user_data["last_connect"], "%Y-%m-%d %H:%M:%S")
                if (now - last_time).total_seconds() < 15: 
                    is_online = True
            except:
                pass
        user_data["is_online"] = is_online
        result.append(user_data)

    return result

@router.get("/pending_users")
async def get_pending_users(user = Depends(require_manage_users), db: aiosqlite.Connection = Depends(get_db)):
    cached_pending = pending_cache.get("all")
    if cached_pending: return cached_pending

    c = await db.cursor()
    await c.execute("SELECT Id, Username, Email, FirstConnect FROM Users WHERE IsApproved = 0 ORDER BY FirstConnect DESC")
    rows = await c.fetchall()
    result = [{"id": r[0], "username": r[1], "email": r[2], "first_connect": r[3]} for r in rows]
    
    pending_cache.set("all", result)
    return result

@router.post("/pending_users/{target_user_id}/approve")
async def approve_user(target_user_id: str, request: Request, user = Depends(require_manage_users), db: aiosqlite.Connection = Depends(get_db)):
    await guard_superadmin_change(user, db, target_user_id=target_user_id)
    c = await db.cursor()
    await c.execute("UPDATE Users SET IsApproved = 1, IsActive = 1 WHERE Id = ?", (target_user_id,))
    
    default_group = await get_default_group_id(db)
    if default_group:
        await c.execute("INSERT OR IGNORE INTO UserGroups (UserId, GroupId) VALUES (?, ?)", (target_user_id, default_group))
    await db.commit()
    
    new_admin_rev = await increment_admin_revision(db)
    await manager.broadcast({"event": "admin_revision", "revision": new_admin_rev})

    await log_event(db, "Изменение прав", user, request.client.host, f"Одобрена заявка пользователя {target_user_id}")
    
    rights_cache.clear()
    accessible_ids_cache.clear()
    pending_cache.clear()
    users_cache.clear() 
    return {"status": "ok"}

@router.delete("/pending_users/{target_user_id}")
async def reject_user(target_user_id: str, request: Request, user = Depends(require_manage_users), db: aiosqlite.Connection = Depends(get_db)):
    touches_superadmin = await guard_superadmin_change(user, db, target_user_id=target_user_id)
    c = await db.cursor()
    await c.execute("UPDATE Users SET IsActive = 0 WHERE Id = ?", (target_user_id,))
    if touches_superadmin:
        await ensure_active_superadmin(db)
    await db.commit()
    
    new_admin_rev = await increment_admin_revision(db)
    await manager.broadcast({"event": "admin_revision", "revision": new_admin_rev})

    rights_cache.clear()
    accessible_ids_cache.clear()
    pending_cache.clear()
    users_cache.clear() 
    return {"status": "ok"}

@router.post("/pending_users/{target_user_id}/restore")
async def restore_pending_user(target_user_id: str, request: Request, user = Depends(require_manage_users), db: aiosqlite.Connection = Depends(get_db)):
    await guard_superadmin_change(user, db, target_user_id=target_user_id)
    c = await db.cursor()
    await c.execute("UPDATE Users SET IsActive = 1 WHERE Id = ?", (target_user_id,))
    await db.commit()
    
    new_admin_rev = await increment_admin_revision(db)
    await manager.broadcast({"event": "admin_revision", "revision": new_admin_rev})

    rights_cache.clear()
    accessible_ids_cache.clear()
    pending_cache.clear()
    users_cache.clear() 
    return {"status": "ok"}

@router.put("/users/{target_user_id}/group")
async def set_user_group(target_user_id: str, req: UserGroupUpdate, request: Request, user = Depends(require_manage_roles), db: aiosqlite.Connection = Depends(get_db)):
    touches_superadmin = await guard_superadmin_change(user, db, target_user_id=target_user_id, group_id=req.group_id)
    c = await db.cursor()
    
    if not req.group_id:
        await c.execute("DELETE FROM UserGroups WHERE UserId = ?", (target_user_id,))
    else:
        await c.execute("DELETE FROM UserGroups WHERE UserId = ?", (target_user_id,))
        await c.execute("INSERT INTO UserGroups (UserId, GroupId) VALUES (?, ?)", (target_user_id, req.group_id))
        
    if touches_superadmin:
        await ensure_active_superadmin(db)
    await db.commit()
    
    new_admin_rev = await increment_admin_revision(db)
    await manager.broadcast({"event": "admin_revision", "revision": new_admin_rev})

    await log_event(db, "Изменение прав", user, request.client.host, f"Изменена группа доступа пользователя {target_user_id}")
    
    groups_cache.clear()
    rights_cache.clear()
    accessible_ids_cache.clear()
    users_cache.clear()
    return {"status": "ok"}

@router.delete("/users/{target_user_id}")
async def ban_user(target_user_id: str, request: Request, user = Depends(require_manage_users), db: aiosqlite.Connection = Depends(get_db)):
    touches_superadmin = await guard_superadmin_change(user, db, target_user_id=target_user_id)
    c = await db.cursor()

    await c.execute("UPDATE Users SET IsActive = 0 WHERE Id = ?", (target_user_id,))
    
    if target_user_id.startswith("local_token_"):
        token_id = target_user_id.replace("local_token_", "")
        await c.execute("UPDATE LocalTokens SET IsActive = 0 WHERE Id = ?", (token_id,))
        users_cache.clear() 
    
    if touches_superadmin:
        await ensure_active_superadmin(db)
    await db.commit()
    
    new_admin_rev = await increment_admin_revision(db)
    await manager.broadcast({"event": "admin_revision", "revision": new_admin_rev})

    await log_event(db, "Изменение прав", user, request.client.host, f"Учетная запись отключена: {target_user_id}")
    
    rights_cache.clear()
    accessible_ids_cache.clear()
    users_cache.clear()
    
    return {"status": "ok"}

@router.post("/users/{target_user_id}/restore")
async def restore_user(target_user_id: str, request: Request, user = Depends(require_manage_users), db: aiosqlite.Connection = Depends(get_db)):
    await guard_superadmin_change(user, db, target_user_id=target_user_id)
    c = await db.cursor()
    await c.execute("UPDATE Users SET IsActive = 1 WHERE Id = ?", (target_user_id,))
    await db.commit()
    
    new_admin_rev = await increment_admin_revision(db)
    await manager.broadcast({"event": "admin_revision", "revision": new_admin_rev})

    await log_event(db, "Изменение прав", user, request.client.host, f"Учетная запись восстановлена: {target_user_id}")
    
    rights_cache.clear()
    accessible_ids_cache.clear()
    users_cache.clear()
    return {"status": "ok"}