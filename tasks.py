import asyncio

from cache import accessible_ids_cache, rights_cache
from database import connect_db
from ws_router import manager


async def cleanup_once():
    async with connect_db() as db:
        # A restore either commits before this selection or waits for cleanup to finish.
        await db.execute("BEGIN IMMEDIATE")
        c = await db.execute("SELECT Value FROM ServerSettings WHERE Key = 'DeletedRetentionDays'")
        row = await c.fetchone()
        retention_days = int(row[0]) if row else 30

        # Expired folders still carry inherited permissions for descendants that survive this cleanup.
        c = await db.execute("""
            WITH RECURSIVE
            Expired(Id) AS (
                SELECT Id FROM Entities
                WHERE Deleted = 1 AND DeletedAt < datetime('now', 'localtime', ?)
            ),
            RequiredParents(Id) AS (
                SELECT parent.Id
                FROM Expired parent JOIN Entities child ON child.FolderId = parent.Id
                WHERE NOT EXISTS (SELECT 1 FROM Expired WHERE Id = child.Id)
                UNION
                SELECT parent.Id
                FROM RequiredParents kept JOIN Entities child ON child.Id = kept.Id
                JOIN Expired parent ON parent.Id = child.FolderId
            )
            SELECT Id FROM Expired
            WHERE NOT EXISTS (SELECT 1 FROM RequiredParents WHERE Id = Expired.Id)
        """, (f"-{retention_days} days",))
        deleted_ids = [row[0] for row in await c.fetchall()]
        if deleted_ids:
            await db.execute("UPDATE DbVersion SET Revision = Revision + 1")
            c = await db.execute("SELECT Revision FROM DbVersion LIMIT 1")
            new_revision = (await c.fetchone())[0]
            await db.executemany("INSERT OR REPLACE INTO DeletedEntities (Id, Revision) VALUES (?, ?)",
                                 [(entity_id, new_revision) for entity_id in deleted_ids])
            ids = [(entity_id,) for entity_id in deleted_ids]
            await db.executemany("DELETE FROM Entities WHERE Id = ?", ids)
            await db.executemany("DELETE FROM EntityPermissions WHERE EntityId = ?", ids)

        c = await db.execute("SELECT Value FROM ServerSettings WHERE Key = 'AuditRetentionDays'")
        row = await c.fetchone()
        audit_days = int(row[0]) if row else 90
        c = await db.execute("DELETE FROM AuditLog WHERE Timestamp < datetime('now', 'localtime', ?)",
                             (f"-{audit_days} days",))
        audit_deleted = c.rowcount
        await db.commit()

    if deleted_ids:
        accessible_ids_cache.clear()
        rights_cache.clear()
        await manager.broadcast({"event": "new_revision", "revision": new_revision})
        print(f"[CLEANUP] Окончательно удалено старых записей: {len(deleted_ids)}.")
    if audit_deleted:
        print(f"[CLEANUP] Удалено старых записей из лога: {audit_deleted}")


async def background_cleanup_task():
    while True:
        try:
            await cleanup_once()
        except Exception as e:
            print(f"[CLEANUP ERROR] Ошибка при очистке БД: {e}")
        await asyncio.sleep(3600)
