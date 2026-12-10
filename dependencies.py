import asyncio

import aiosqlite
import httpx
import hashlib
from datetime import datetime
from fastapi import Header, HTTPException, Depends
from starlette.requests import HTTPConnection
from config import CENTRAL_AUTH_URL
from database import get_db
from utils import get_user_id

async def verify_user(connection: HTTPConnection, authorization: str = Header(...), db: aiosqlite.Connection = Depends(get_db)):
    return await verify_credentials(authorization, db, connection.app.state.auth_client)


async def verify_user_for_rights(
    connection: HTTPConnection, authorization: str = Header(...), db: aiosqlite.Connection = Depends(get_db)
):
    # CLEAR.bat 6.6.2.1 blocks further sync after any failed rights request.
    # Retry a transient failure within its ten-second HTTP timeout.
    for attempt in range(2):
        try:
            async with asyncio.timeout(3.5):
                return await verify_user(connection, authorization, db)
        except TimeoutError:
            if attempt:
                raise HTTPException(503, "Central auth server unavailable")
        except HTTPException as error:
            if error.status_code != 503 or attempt:
                raise
        await asyncio.sleep(0.2)


async def verify_credentials(authorization: str, db: aiosqlite.Connection, auth_client: httpx.AsyncClient):
    if not authorization.startswith("Bearer "): 
        raise HTTPException(401, "Invalid token format")
    
    token = authorization.replace("Bearer ", "").strip()

    if token.startswith("cl_"):
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        c = await db.cursor()
        await c.execute("SELECT Description, ExpiresAt, Id, IsActive FROM LocalTokens WHERE TokenHash = ?", (token_hash,))
        row = await c.fetchone()
        if not row:
            raise HTTPException(401, "Invalid or deleted local token")

        description, expires_at, token_id, is_active = row
        if is_active is not None and not is_active:
            raise HTTPException(403, "Token is disabled")
        if expires_at and datetime.strptime(expires_at, "%Y-%m-%d %H:%M:%S") < datetime.now():
            raise HTTPException(401, "Local token has expired")

        # Use the same ID as the local user created by the admin token endpoint.
        return {"id": token_id, "email": f"local_token_{token_id}", "username": f"Token: {description}", "is_local_token": True}
    try:
        resp = await auth_client.get(
            f"{CENTRAL_AUTH_URL}/auth/verify",
            headers={
                "Authorization": authorization,
                "User-Agent": "CLEAR-Node/1.0",
                "Accept": "application/json",
            },
            follow_redirects=True,
        )
    except httpx.RequestError as error:
        print(f"[NETWORK ERROR] Central auth request failed: {type(error).__name__}")
        raise HTTPException(503, "Central auth server unavailable") from error

    if resp.status_code in (401, 403):
        print(f"[AUTH ERROR] Central server rejected the token ({resp.status_code})")
        raise HTTPException(401, "Invalid token from central auth")
    if resp.status_code != 200:
        print(f"[NETWORK ERROR] Central auth returned HTTP {resp.status_code}")
        raise HTTPException(503, "Central auth server unavailable")

    try:
        user_data = resp.json()
    except ValueError as error:
        raise HTTPException(503, "Invalid response from central auth") from error
    if not isinstance(user_data, dict):
        raise HTTPException(503, "Invalid response from central auth")
    for key in ("username", "email"):
        value = user_data.get(key)
        user_data[key] = value.strip() if isinstance(value, str) else ""
    if not (user_data["username"] or user_data["email"]):
        raise HTTPException(503, "Invalid response from central auth")
    user_data["is_local_token"] = False
    c = await db.execute("SELECT IsActive FROM Users WHERE Id = ?", (get_user_id(user_data),))
    row = await c.fetchone()
    if row and row[0] is not None and not row[0]:
        raise HTTPException(403, "User account is disabled")
    return user_data


async def require_manage_roles(user = Depends(verify_user), db: aiosqlite.Connection = Depends(get_db)):
    if user.get("is_local_token"): raise HTTPException(403, "Access denied for local tokens")
    user_id = get_user_id(user)
    c = await db.cursor()
    await c.execute("""SELECT 1 FROM Groups g JOIN UserGroups ug ON g.Id = ug.GroupId 
                 WHERE ug.UserId = ? AND g.IsDeleted = 0 AND (g.IsSuperAdmin = 1 OR g.CanManageRoles = 1)""", (user_id,))
    if not await c.fetchone(): raise HTTPException(403, "Insufficient permissions to manage roles and access")
    return user

async def require_manage_users(user = Depends(verify_user), db: aiosqlite.Connection = Depends(get_db)):
    if user.get("is_local_token"): raise HTTPException(403, "Access denied for local tokens")
    user_id = get_user_id(user)
    c = await db.cursor()
    await c.execute("""SELECT 1 FROM Groups g JOIN UserGroups ug ON g.Id = ug.GroupId 
                 WHERE ug.UserId = ? AND g.IsDeleted = 0 AND (g.IsSuperAdmin = 1 OR g.CanManageUsers = 1)""", (user_id,))
    if not await c.fetchone(): raise HTTPException(403, "Insufficient permissions to manage roles and access")
    return user

async def require_manage_settings(user = Depends(verify_user), db: aiosqlite.Connection = Depends(get_db)):
    if user.get("is_local_token"): raise HTTPException(403, "Access denied for local tokens")
    user_id = get_user_id(user)
    c = await db.cursor()
    await c.execute("""SELECT 1 FROM Groups g JOIN UserGroups ug ON g.Id = ug.GroupId 
                 WHERE ug.UserId = ? AND g.IsDeleted = 0 AND (g.IsSuperAdmin = 1 OR g.CanManageSettings = 1)""", (user_id,))
    if not await c.fetchone(): raise HTTPException(403, "Insufficient permissions to manage settings")
    return user

async def require_read_log(user = Depends(verify_user), db: aiosqlite.Connection = Depends(get_db)):
    if user.get("is_local_token"): raise HTTPException(403, "Access denied for local tokens")
    user_id = get_user_id(user)
    c = await db.cursor()
    await c.execute("""SELECT 1 FROM Groups g JOIN UserGroups ug ON g.Id = ug.GroupId 
                 WHERE ug.UserId = ? AND g.IsDeleted = 0 AND (g.IsSuperAdmin = 1 OR g.CanReadLog = 1)""", (user_id,))
    if not await c.fetchone(): raise HTTPException(403, "Insufficient permissions to read event logs")
    return user

async def require_superadmin(user = Depends(verify_user), db: aiosqlite.Connection = Depends(get_db)):
    if user.get("is_local_token"): raise HTTPException(403, "Access denied for local tokens")
    user_id = get_user_id(user)
    c = await db.cursor()
    await c.execute("""SELECT 1 FROM Groups g JOIN UserGroups ug ON g.Id = ug.GroupId 
                 WHERE ug.UserId = ? AND g.IsDeleted = 0 AND g.IsSuperAdmin = 1""", (user_id,))
    if not await c.fetchone(): raise HTTPException(403, "Super-Admin privileges required")
    return user

async def guard_superadmin_change(user, db, *, group_id=None, target_user_id=None, grant_superadmin=False):
    # Keep the protection check and the write in the same SQLite transaction.
    await db.execute("BEGIN IMMEDIATE")
    if grant_superadmin:
        await require_superadmin(user, db)
        return True
    c = await db.execute("""
        SELECT 1 FROM Groups g
        WHERE g.IsSuperAdmin = 1 AND (
            g.Id = ? OR (g.IsDeleted = 0 AND EXISTS (
                SELECT 1 FROM UserGroups ug WHERE ug.GroupId = g.Id AND ug.UserId = ?
            ))
        )
        LIMIT 1
    """, (group_id, target_user_id))
    if await c.fetchone():
        await require_superadmin(user, db)
        return True
    return False


async def ensure_active_superadmin(db):
    c = await db.execute("""
        SELECT 1
        FROM Users u
        JOIN UserGroups ug ON ug.UserId = u.Id
        JOIN Groups g ON g.Id = ug.GroupId
        WHERE u.IsApproved = 1 AND COALESCE(u.IsActive, 1) = 1
          AND substr(u.Id, 1, 12) != 'local_token_'
          AND g.IsSuperAdmin = 1 AND g.IsDeleted = 0
        LIMIT 1
    """)
    if not await c.fetchone():
        await db.rollback()
        raise HTTPException(409, "At least one active, approved superadmin must remain.")


async def get_default_group_id(db):
    c = await db.execute("""
        SELECT g.Id FROM ServerSettings s JOIN Groups g ON g.Id = s.Value
        WHERE s.Key = 'DefaultGroupId' AND g.IsSuperAdmin = 0 AND g.IsDeleted = 0
    """)
    row = await c.fetchone()
    return row[0] if row else None


async def increment_admin_revision(db: aiosqlite.Connection) -> int:
    c = await db.cursor()
    await c.execute("INSERT INTO DbVersion (Revision, AdminRevision) SELECT 0, 0 WHERE NOT EXISTS (SELECT 1 FROM DbVersion)")
    
    await c.execute("UPDATE DbVersion SET AdminRevision = AdminRevision + 1")
    await c.execute("SELECT AdminRevision FROM DbVersion LIMIT 1")
    row = await c.fetchone()
    await db.commit()
    return row[0] if row else 1