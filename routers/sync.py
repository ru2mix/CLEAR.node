import aiosqlite
import asyncio
import os
from collections import defaultdict, deque
from ws_router import manager
from cache import workspace_key_cache, rights_cache, accessible_ids_cache
from fastapi import APIRouter, Depends, HTTPException, Request
from database import get_db
from dependencies import verify_user, verify_user_for_rights
from utils import get_user_id, log_event
from models import SyncRequest
from datetime import datetime

router = APIRouter(prefix="/sync", tags=["Sync"])

db_write_lock = asyncio.Lock()

@router.get("/workspace_key")
async def get_workspace_key(user = Depends(verify_user), db: aiosqlite.Connection = Depends(get_db)):
    user_id = get_user_id(user)
    
    cached_key = workspace_key_cache.get(user_id)
    if cached_key: return cached_key

    c = await db.cursor()
    try: await c.execute("SELECT IsApproved, IsActive FROM Users WHERE Id = ?", (user_id,))
    except: await c.execute("SELECT IsApproved, 1 FROM Users WHERE Id = ?", (user_id,))
    urow = await c.fetchone()
    
    if not urow or not urow[0]: 
        raise HTTPException(403, "No access to workspace key (not approved)")
    if urow[1] is not None and not bool(urow[1]): 
        raise HTTPException(403, "Account disabled")
        
    await c.execute("SELECT Value FROM ServerSettings WHERE Key = 'MasterKey'")
    row = await c.fetchone()
    
    result = {"key": row[0] if row else ""}
    workspace_key_cache.set(user_id, result)
    return result

@router.get("/my_rights")
async def get_my_rights(user = Depends(verify_user_for_rights), db: aiosqlite.Connection = Depends(get_db)):
    user_id = get_user_id(user)
    
    cached_rights = rights_cache.get(user_id)
    if cached_rights: return cached_rights

    c = await db.cursor()
    username = user.get("username", "Unknown")
    email = user.get("email", "")

    # Serialize the empty-database check with the first admin assignment.
    await c.execute("BEGIN IMMEDIATE")
    await c.execute("SELECT IsApproved, IsActive FROM Users WHERE Id = ?", (user_id,))
    user_row = await c.fetchone()

    if not user_row:
        await c.execute("SELECT 1 FROM Users LIMIT 1")
        if not await c.fetchone():
            bootstrap_user = os.getenv("CLEAR_NODE_BOOTSTRAP_USER", "").strip()
            if not bootstrap_user or user_id != bootstrap_user or user.get("is_local_token"):
                await db.rollback()
                raise HTTPException(403, "The configured first admin must sign in before this node can be used")
            await c.execute("INSERT INTO Users (Id, Username, Email, IsApproved) VALUES (?, ?, ?, 1)",
                            (user_id, username, email))
            await c.execute("INSERT INTO UserGroups (UserId, GroupId) VALUES (?, 'admin_group')", (user_id,))
            is_approved = True
        else:
            await c.execute("SELECT 1 FROM UserGroups WHERE UserId = ? LIMIT 1", (user_id,))
            is_approved = await c.fetchone() is not None
            await c.execute("INSERT INTO Users (Id, Username, Email, IsApproved) VALUES (?, ?, ?, ?)",
                            (user_id, username, email, is_approved))
    else:
        is_approved = bool(user_row[0])
        if user_row[1] is not None and not user_row[1]:
            raise HTTPException(403, "Account disabled by administrator")
        await c.execute("UPDATE Users SET LastConnect = datetime('now', 'localtime'), Username = ?, Email = ? WHERE Id = ?",
                        (username, email, user_id))
    await db.commit()

    r = { "is_superadmin": False, "can_add": False, "can_edit": False, "can_delete": False, "can_save_local": False, "can_manage_users": False, "can_read_log": False, "can_manage_roles": False, "can_manage_settings": False, "is_pending": not is_approved, "folders": {} }
    
    if not is_approved:
        rights_cache.set(user_id, r)
        return r

    await c.execute("""SELECT g.IsSuperAdmin, g.CanAdd, g.CanEdit, g.CanDelete, g.CanSaveLocal, g.CanManageUsers, g.CanReadLog, g.CanManageRoles, g.CanManageSettings 
                 FROM Groups g JOIN UserGroups ug ON g.Id = ug.GroupId WHERE ug.UserId = ? AND g.IsDeleted = 0""", (user_id,))
    rows = await c.fetchall()
    
    if rows:
        r["is_superadmin"] = any(x[0] for x in rows); r["can_add"] = any(x[1] for x in rows); r["can_edit"] = any(x[2] for x in rows)
        r["can_delete"] = any(x[3] for x in rows); r["can_save_local"] = any(x[4] for x in rows); r["can_manage_users"] = any(x[5] for x in rows)
        r["can_read_log"] = any(x[6] for x in rows); r["can_manage_roles"] = any(x[7] for x in rows); r["can_manage_settings"] = any(x[8] for x in rows)

    if r["is_superadmin"]:
        for k in r.keys(): 
            if k not in ["is_pending", "folders"]: r[k] = True

    if not r["is_superadmin"]:
        await c.execute("""
        WITH RECURSIVE
        EntityAccess AS (
            SELECT e.Id, e.FolderId,
                CASE WHEN EXISTS (SELECT 1 FROM EntityPermissions WHERE EntityId = e.Id) THEN 1 ELSE 0 END AS HasRestrict,
                COALESCE((SELECT ep.AccessLevel FROM EntityPermissions ep JOIN UserGroups ug ON ep.GroupId = ug.GroupId JOIN Groups g ON g.Id = ug.GroupId WHERE ep.EntityId = e.Id AND ug.UserId = ? AND g.IsDeleted = 0 ORDER BY CASE ep.AccessLevel WHEN 'Нет доступа' THEN 1 WHEN 'none' THEN 1 WHEN 'Чтение / Запись' THEN 2 WHEN 'write' THEN 2 WHEN 'Чтение' THEN 3 WHEN 'read' THEN 3 END LIMIT 1), 'inherited') AS DirectAccess
            FROM Entities e
            WHERE e.FolderId = '' OR e.FolderId IS NULL

            UNION ALL

            SELECT e.Id, e.FolderId,
                CASE WHEN ea.HasRestrict = 1 OR EXISTS (SELECT 1 FROM EntityPermissions WHERE EntityId = e.Id) THEN 1 ELSE 0 END,
                CASE
                    WHEN EXISTS (SELECT 1 FROM EntityPermissions WHERE EntityId = e.Id) THEN
                        COALESCE((SELECT ep.AccessLevel FROM EntityPermissions ep JOIN UserGroups ug ON ep.GroupId = ug.GroupId JOIN Groups g ON g.Id = ug.GroupId WHERE ep.EntityId = e.Id AND ug.UserId = ? AND g.IsDeleted = 0 ORDER BY CASE ep.AccessLevel WHEN 'Нет доступа' THEN 1 WHEN 'none' THEN 1 WHEN 'Чтение / Запись' THEN 2 WHEN 'write' THEN 2 WHEN 'Чтение' THEN 3 WHEN 'read' THEN 3 END LIMIT 1), ea.DirectAccess)
                    ELSE ea.DirectAccess
                END
            FROM Entities e
            JOIN EntityAccess ea ON e.FolderId = ea.Id
        )
        SELECT Id, DirectAccess FROM EntityAccess WHERE DirectAccess IN ('Чтение', 'Чтение / Запись', 'read', 'write')
        """, (user_id, user_id))
        rows_folders = await c.fetchall()
        r["folders"] = {row[0]: row[1] for row in rows_folders}

    rights_cache.set(user_id, r)
    return r

@router.get("/revision")
async def get_revision(user = Depends(verify_user), db: aiosqlite.Connection = Depends(get_db)):
    user_id = get_user_id(user)
    try:
        c = await db.cursor()
        await c.execute("UPDATE Users SET LastConnect = ? WHERE Id = ?", (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), user_id))
        await db.commit()
    except Exception:
        pass
    c = await db.cursor()
    await c.execute("SELECT Revision FROM DbVersion LIMIT 1")
    rev_row = await c.fetchone()
    return {"revision": rev_row[0] if rev_row else 0}

@router.get("/accessible_ids")
async def get_accessible_ids(user = Depends(verify_user), db: aiosqlite.Connection = Depends(get_db)):
    user_id = get_user_id(user)
    
    cached_ids = accessible_ids_cache.get(user_id)
    if cached_ids: return cached_ids

    c = await db.cursor()
    await c.execute("SELECT IsApproved FROM Users WHERE Id = ?", (user_id,))
    row = await c.fetchone()
    if not row or not row[0]: return []

    await c.execute("SELECT 1 FROM Groups g JOIN UserGroups ug ON g.Id = ug.GroupId WHERE ug.UserId = ? AND g.IsSuperAdmin = 1 AND g.IsDeleted = 0", (user_id,))
    is_super = await c.fetchone() is not None

    if is_super:
        await c.execute("SELECT Id FROM Entities WHERE Deleted = 0")
    else:
        query = """
        WITH RECURSIVE
        EntityAccess AS (
            SELECT e.Id, e.FolderId,
                CASE WHEN EXISTS (SELECT 1 FROM EntityPermissions WHERE EntityId = e.Id) THEN 1 ELSE 0 END AS HasRestrict,
                CASE 
                    WHEN EXISTS (SELECT 1 FROM EntityPermissions ep JOIN UserGroups ug ON ep.GroupId = ug.GroupId JOIN Groups g ON g.Id = ug.GroupId WHERE ep.EntityId = e.Id AND ug.UserId = ? AND ep.AccessLevel IN ('Нет доступа', 'none') AND g.IsDeleted = 0) THEN 0
                    WHEN EXISTS (SELECT 1 FROM EntityPermissions ep JOIN UserGroups ug ON ep.GroupId = ug.GroupId JOIN Groups g ON g.Id = ug.GroupId WHERE ep.EntityId = e.Id AND ug.UserId = ? AND ep.AccessLevel IN ('Чтение', 'Чтение / Запись', 'read', 'write') AND g.IsDeleted = 0) THEN 1 
                    ELSE 0 
                END AS HasAccess
            FROM Entities e
            WHERE e.FolderId = '' OR e.FolderId IS NULL

            UNION ALL

            SELECT e.Id, e.FolderId,
                CASE WHEN ea.HasRestrict = 1 OR EXISTS (SELECT 1 FROM EntityPermissions WHERE EntityId = e.Id) THEN 1 ELSE 0 END,
                CASE
                    WHEN EXISTS (SELECT 1 FROM EntityPermissions WHERE EntityId = e.Id) THEN
                        CASE 
                            WHEN EXISTS (SELECT 1 FROM EntityPermissions ep JOIN UserGroups ug ON ep.GroupId = ug.GroupId JOIN Groups g ON g.Id = ug.GroupId WHERE ep.EntityId = e.Id AND ug.UserId = ? AND ep.AccessLevel IN ('Нет доступа', 'none') AND g.IsDeleted = 0) THEN 0
                            WHEN EXISTS (SELECT 1 FROM EntityPermissions ep JOIN UserGroups ug ON ep.GroupId = ug.GroupId JOIN Groups g ON g.Id = ug.GroupId WHERE ep.EntityId = e.Id AND ug.UserId = ? AND ep.AccessLevel IN ('Чтение', 'Чтение / Запись', 'read', 'write') AND g.IsDeleted = 0) THEN 1 
                            ELSE ea.HasAccess 
                        END
                    ELSE ea.HasAccess
                END
            FROM Entities e
            JOIN EntityAccess ea ON e.FolderId = ea.Id
        )
        SELECT e.Id
        FROM Entities e
        JOIN EntityAccess ea ON e.Id = ea.Id
        WHERE e.Deleted = 0 AND (ea.HasRestrict = 0 OR ea.HasAccess = 1)
        """
        await c.execute(query, (user_id, user_id, user_id, user_id))

    rows = await c.fetchall()
    result = [r[0] for r in rows]
    accessible_ids_cache.set(user_id, result)
    return result

@router.get("/pull")
async def pull_data(since_revision: int = 0, request: Request = None, user = Depends(verify_user), db: aiosqlite.Connection = Depends(get_db)):
    c = await db.cursor()
    user_id = get_user_id(user)
    
    await c.execute("SELECT IsApproved FROM Users WHERE Id = ?", (user_id,))
    row = await c.fetchone()
    if not row or not row[0]: return []

    await c.execute("SELECT 1 FROM Groups g JOIN UserGroups ug ON g.Id = ug.GroupId WHERE ug.UserId = ? AND g.IsSuperAdmin = 1 AND g.IsDeleted = 0", (user_id,))
    is_super = await c.fetchone() is not None

    if is_super:
        await c.execute("SELECT Id, EncryptedData, Deleted, Revision FROM Entities WHERE Revision > ?", (since_revision,))
    else:
        query = """
        WITH RECURSIVE
        EntityAccess AS (
            SELECT e.Id, e.FolderId,
                CASE WHEN EXISTS (SELECT 1 FROM EntityPermissions WHERE EntityId = e.Id) THEN 1 ELSE 0 END AS HasRestrict,
                CASE 
                    WHEN EXISTS (SELECT 1 FROM EntityPermissions ep JOIN UserGroups ug ON ep.GroupId = ug.GroupId JOIN Groups g ON g.Id = ug.GroupId WHERE ep.EntityId = e.Id AND ug.UserId = ? AND ep.AccessLevel IN ('Нет доступа', 'none') AND g.IsDeleted = 0) THEN 0
                    WHEN EXISTS (SELECT 1 FROM EntityPermissions ep JOIN UserGroups ug ON ep.GroupId = ug.GroupId JOIN Groups g ON g.Id = ug.GroupId WHERE ep.EntityId = e.Id AND ug.UserId = ? AND ep.AccessLevel IN ('Чтение', 'Чтение / Запись', 'read', 'write') AND g.IsDeleted = 0) THEN 1 
                    ELSE 0 
                END AS HasAccess
            FROM Entities e
            WHERE e.FolderId = '' OR e.FolderId IS NULL

            UNION ALL

            SELECT e.Id, e.FolderId,
                CASE WHEN ea.HasRestrict = 1 OR EXISTS (SELECT 1 FROM EntityPermissions WHERE EntityId = e.Id) THEN 1 ELSE 0 END,
                CASE
                    WHEN EXISTS (SELECT 1 FROM EntityPermissions WHERE EntityId = e.Id) THEN
                        CASE 
                            WHEN EXISTS (SELECT 1 FROM EntityPermissions ep JOIN UserGroups ug ON ep.GroupId = ug.GroupId JOIN Groups g ON g.Id = ug.GroupId WHERE ep.EntityId = e.Id AND ug.UserId = ? AND ep.AccessLevel IN ('Нет доступа', 'none') AND g.IsDeleted = 0) THEN 0
                            WHEN EXISTS (SELECT 1 FROM EntityPermissions ep JOIN UserGroups ug ON ep.GroupId = ug.GroupId JOIN Groups g ON g.Id = ug.GroupId WHERE ep.EntityId = e.Id AND ug.UserId = ? AND ep.AccessLevel IN ('Чтение', 'Чтение / Запись', 'read', 'write') AND g.IsDeleted = 0) THEN 1 
                            ELSE ea.HasAccess 
                        END
                    ELSE ea.HasAccess
                END
            FROM Entities e
            JOIN EntityAccess ea ON e.FolderId = ea.Id
        )
        SELECT e.Id, e.EncryptedData, e.Deleted, e.Revision
        FROM Entities e
        JOIN EntityAccess ea ON e.Id = ea.Id
        WHERE e.Revision > ? AND (ea.HasRestrict = 0 OR ea.HasAccess = 1)
        """
        await c.execute(query, (user_id, user_id, user_id, user_id, since_revision))

    rows = await c.fetchall()
    return [{"id": r[0], "encrypted_data": r[1], "deleted": bool(r[2]), "revision": r[3]} for r in rows]

async def can_write_entity(c, user_id, entity_id, moving_id=None, *, enforce_acl=True):
    await c.execute("""
        WITH RECURSIVE Ancestors(Id) AS (
            SELECT ?
            UNION
            SELECT e.FolderId FROM Entities e JOIN Ancestors a ON a.Id = e.Id
            WHERE e.FolderId IS NOT NULL AND e.FolderId <> ''
        )
        SELECT a.Id, e.FolderId, e.Id IS NOT NULL,
            EXISTS (SELECT 1 FROM EntityPermissions WHERE EntityId = a.Id),
            (SELECT MIN(CASE ep.AccessLevel
                WHEN 'none' THEN 0 WHEN 'Нет доступа' THEN 0
                WHEN 'write' THEN 1 WHEN 'Чтение / Запись' THEN 1
                ELSE 2 END)
             FROM EntityPermissions ep
             JOIN UserGroups ug ON ug.GroupId = ep.GroupId
             JOIN Groups g ON g.Id = ug.GroupId
             WHERE ep.EntityId = a.Id AND ug.UserId = ? AND g.IsDeleted = 0)
        FROM Ancestors a LEFT JOIN Entities e ON e.Id = a.Id
    """, (entity_id, user_id))
    ancestors = {row[0]: row[1:] for row in await c.fetchall()}
    if moving_id in ancestors:
        return False

    # Resolve the closest rule, but validate the entire chain before allowing a write.
    initial_id = entity_id
    restricted = False
    effective_access = None
    while True:
        if entity_id not in ancestors:
            return False
        parent_id, exists, has_rules, access = ancestors.pop(entity_id)
        if not exists and entity_id != initial_id:
            return False
        restricted = restricted or has_rules
        if effective_access is None:
            effective_access = access
        if not parent_id:
            break
        entity_id = parent_id

    if not enforce_acl:
        return True
    if effective_access is not None:
        return effective_access == 1
    return not restricted


@router.post("/push")
async def push_data(req: SyncRequest, request: Request, user = Depends(verify_user), db: aiosqlite.Connection = Depends(get_db)):
    c = await db.cursor()
    user_id = get_user_id(user)
    processed_count = 0
    conflicts = {}
    pending = deque(enumerate(req.entities))
    waiting_for_parent = defaultdict(list)

    async with db_write_lock:
        try:
            await c.execute("BEGIN IMMEDIATE")

            await c.execute("SELECT IsApproved FROM Users WHERE Id = ?", (user_id,))
            row = await c.fetchone()
            if not row or not row[0]:
                raise HTTPException(403, "Access denied: user is in quarantine.")

            await c.execute("""SELECT MAX(g.IsSuperAdmin), MAX(g.CanAdd), MAX(g.CanEdit), MAX(g.CanDelete)
                FROM Groups g JOIN UserGroups ug ON g.Id = ug.GroupId
                WHERE ug.UserId = ? AND g.IsDeleted = 0""", (user_id,))
            is_super, can_add, can_edit, can_delete = await c.fetchone()
            if not any((is_super, can_add, can_edit, can_delete)):
                await db.rollback()
                await log_event(db, "Warning", user, request.client.host, "Unauthorized data submission attempt.")
                raise HTTPException(403, "No write permissions.")

            await c.execute("SELECT Revision FROM DbVersion LIMIT 1")
            current_revision = (await c.fetchone())[0]
            new_rev = current_revision + 1
            await c.execute("""INSERT OR IGNORE INTO Entities (Id, FolderId, EncryptedData, Deleted, Revision, DeletedAt)
                VALUES ('root', '', '', 0, 0, NULL)""")

            while pending:
                index, item = pending.popleft()
                await c.execute("SELECT FolderId, Revision FROM Entities WHERE Id = ?", (item.id,))
                entry = await c.fetchone()
                old_folder, old_revision = entry if entry else ("", 0)

                # Legacy clients send zero or omit base_revision for unversioned writes.
                if item.base_revision and item.base_revision != old_revision:
                    # CLEAR.bat treats IDs in a successful response as instructions to
                    # delete local records. Reject this batch and retain pending edits.
                    raise HTTPException(409, detail={
                        "code": "stale_revision",
                        "id": item.id,
                        "current_revision": old_revision,
                    })

                folder_id = item.folder_id or 'root'
                if item.id == 'root':
                    folder_id = ''
                elif item.deleted and entry:
                    folder_id = old_folder

                if not is_super:
                    if ((item.deleted and not can_delete)
                            or (entry and not item.deleted and not can_edit)
                            or (not entry and not can_add)):
                        conflicts[index] = item.id
                        continue

                    if not await can_write_entity(c, user_id, item.id):
                        conflicts[index] = item.id
                        continue

                if folder_id and (not entry or folder_id != old_folder):
                    await c.execute("SELECT 1 FROM Entities WHERE Id = ?", (folder_id,))
                    if not await c.fetchone():
                        # A folder can arrive after its children in the same push.
                        waiting_for_parent[folder_id].append((index, item))
                        continue
                    if not await can_write_entity(c, user_id, folder_id, moving_id=item.id, enforce_acl=not is_super):
                        conflicts[index] = item.id
                        continue

                deleted_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S") if item.deleted else None
                if entry:
                    await c.execute("""UPDATE Entities
                        SET FolderId = ?, EncryptedData = ?, Revision = ?, Deleted = ?, DeletedAt = ?
                        WHERE Id = ?""", (folder_id, item.encrypted_data, new_rev, item.deleted, deleted_at, item.id))
                else:
                    await c.execute("""INSERT INTO Entities (Id, FolderId, EncryptedData, Revision, Deleted, DeletedAt)
                        VALUES (?, ?, ?, ?, ?, ?)""",
                        (item.id, folder_id, item.encrypted_data, new_rev, item.deleted, deleted_at))

                processed_count += 1
                pending.extend(waiting_for_parent.pop(item.id, ()))

            for waiting in waiting_for_parent.values():
                conflicts.update((index, item.id) for index, item in waiting)

            if processed_count:
                await c.execute("UPDATE DbVersion SET Revision = ?", (new_rev,))
                await log_event(db, "Data change", user, request.client.host,
                                f"Successfully processed {processed_count} out of {len(req.entities)} objects.",
                                commit=False)
                await db.commit()
            else:
                await db.rollback()
                new_rev = current_revision

        except HTTPException:
            await db.rollback()
            raise
        except Exception as e:
            await db.rollback()
            print(f"Database error during write: {e}")
            raise HTTPException(500, "Error writing to database.")

        if processed_count:
            accessible_ids_cache.clear()
            rights_cache.clear()

    if processed_count:
        await manager.broadcast({"event": "new_revision", "revision": new_rev})

    return {"status": "ok", "new_revision": new_rev, "conflicts": [conflicts[index] for index in sorted(conflicts)]}


@router.get("/deleted")
async def pull_deleted_entities(since_revision: int = 0, user = Depends(verify_user), db: aiosqlite.Connection = Depends(get_db)):
    c = await db.cursor()
    user_id = get_user_id(user)
    await c.execute("SELECT IsApproved FROM Users WHERE Id = ?", (user_id,))
    row = await c.fetchone()
    if not row or not row[0]: 
        return []

    await c.execute("SELECT Id, Revision FROM DeletedEntities WHERE Revision > ?", (since_revision,))
    rows = await c.fetchall()
    
    return [{"id": r[0], "revision": r[1]} for r in rows]