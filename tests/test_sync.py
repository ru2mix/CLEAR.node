from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager, chdir, closing
from pathlib import Path
import asyncio
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from fastapi import FastAPI, WebSocketDisconnect
from fastapi.testclient import TestClient
import httpx

import database
import tasks
import ws_router
from routers import admin_groups, admin_system, admin_users, sync


class CentralAuth:
    def __init__(self):
        self.revoked = {"expired-central-session"}

    async def get(self, url, *, headers, **options):
        username = headers["Authorization"].split()[-1]
        if username in self.revoked:
            return httpx.Response(401, json={"detail": "Session expired"})
        return httpx.Response(200, json={"username": username, "email": f"{username}@example.invalid"})


class SyncTests(unittest.TestCase):
    def setUp(self):
        temp = Path(self.enterContext(TemporaryDirectory()))
        self.db_path = temp / "database.db"
        self.enterContext(patch.object(database, "DB_PATH", str(self.db_path)))
        self.addCleanup(sync.rights_cache.clear)
        self.addCleanup(sync.accessible_ids_cache.clear)
        self.addCleanup(sync.workspace_key_cache.clear)
        self.addCleanup(admin_groups.groups_cache.clear)
        self.addCleanup(admin_system.settings_cache.clear)
        self.addCleanup(admin_system.tokens_cache.clear)

        with chdir(temp):
            asyncio.run(database.init_db())

        app = FastAPI()
        self.central_auth = CentralAuth()
        app.state.auth_client = self.central_auth
        for module in (admin_groups, admin_system, admin_users, sync, ws_router):
            app.include_router(module.router)
        self.client = self.enterContext(TestClient(app))
        self.admin = self.headers("admin")
        self.editor = self.headers("editor")
        self.assertTrue(self.ok(self.client.get("/sync/my_rights", headers=self.admin))["is_superadmin"])

    def headers(self, token):
        return {"Authorization": f"Bearer {token}"}

    def ok(self, response):
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def push(self, who, *items):
        return self.ok(self.client.post("/sync/push", headers=who, json={"entities": items}))

    def item(self, entity_id, folder_id="root", **changes):
        return {"id": entity_id, "folder_id": folder_id, "encrypted_data": entity_id, **changes}

    def enable_editor(self):
        self.assertTrue(self.ok(self.client.get("/sync/my_rights", headers=self.editor))["is_pending"])
        self.ok(self.client.post("/admin/pending_users/editor/approve", headers=self.admin))
        self.ok(self.client.put("/admin/users/editor/group", headers=self.admin, json={"group_id": "moder_group"}))

    def set_permission(self, entity_id, group_id, access_level):
        self.ok(self.client.post("/admin/permissions", headers=self.admin, json={
            "entity_id": entity_id, "group_id": group_id, "access_level": access_level,
        }))

    def create_token(self):
        payload = self.ok(self.client.post("/admin/tokens", headers=self.admin, json={"description": "Integration"}))
        return self.headers(payload["token"])

    def entries(self):
        return {entry["id"]: entry for entry in self.ok(self.client.get("/sync/pull", headers=self.admin))}

    def test_auth_failure_and_invalid_sync_requests_have_distinct_statuses(self):
        missing = self.client.get("/sync/my_rights")
        self.assertEqual(missing.status_code, 422)
        self.assertEqual(missing.json()["detail"][0]["loc"], ["header", "authorization"])

        invalid_token = self.client.get("/sync/my_rights", headers=self.headers("expired-central-session"))
        self.assertEqual(invalid_token.status_code, 401)

        invalid_body = self.client.post("/sync/push", headers=self.admin, json={})
        self.assertEqual(invalid_body.status_code, 422)
        self.assertEqual(invalid_body.json()["detail"][0]["loc"], ["body", "entities"])

    def test_existing_local_token_resolves_to_its_approved_user(self):
        token = self.create_token()
        self.assertFalse(self.ok(self.client.get("/sync/my_rights", headers=token))["is_pending"])
        self.assertTrue(self.ok(self.client.get("/sync/workspace_key", headers=token))["key"])
        self.assertEqual(self.client.get("/admin/settings", headers=token).status_code, 403)

        token_id = self.ok(self.client.get("/admin/tokens", headers=self.admin))[0]["id"]
        self.ok(self.client.delete(f"/admin/tokens/{token_id}", headers=self.admin))
        self.assertEqual(self.client.get("/sync/workspace_key", headers=token).status_code, 403)

    def test_local_token_expiry_is_checked_after_a_successful_request(self):
        token = self.create_token()
        self.ok(self.client.get("/sync/my_rights", headers=token))
        with closing(sqlite3.connect(self.db_path)) as db, db:
            db.execute("UPDATE LocalTokens SET ExpiresAt = '2000-01-01 00:00:00'")
        self.assertEqual(self.client.get("/sync/my_rights", headers=token).status_code, 401)

    def test_inherited_read_permission_blocks_creating_editing_deleting_and_moving(self):
        self.enable_editor()
        self.push(self.admin, self.item("restricted"), self.item("inner", "restricted"),
                  self.item("inside", "inner"), self.item("outside"))
        self.set_permission("restricted", "moder_group", "read")
        revision = self.ok(self.client.get("/sync/revision", headers=self.admin))["revision"]

        result = self.push(
            self.editor, self.item("new", "inner"), self.item("inside", "inner", encrypted_data="edited"),
            self.item("inside", deleted=True), self.item("inside"), self.item("outside", "inner"),
        )
        self.assertEqual(result["conflicts"], ["new", "inside", "inside", "inside", "outside"])
        self.assertEqual(result["new_revision"], revision)
        self.assertEqual(self.entries()["inside"]["encrypted_data"], "inside")
        self.assertFalse(self.entries()["inside"]["deleted"])
        self.assertNotIn("new", self.entries())
        ids = self.ok(self.client.get("/sync/accessible_ids", headers=self.editor))
        self.assertIn("inside", ids)

    def test_write_permission_allows_inheritance_and_children_before_their_parent(self):
        self.enable_editor()
        self.push(self.admin, self.item("restricted"))
        self.set_permission("restricted", "moder_group", "write")

        result = self.push(self.editor, self.item("child", "parent"), self.item("parent", "restricted"))
        self.assertEqual(result["conflicts"], [])
        self.assertEqual(self.entries()["child"]["revision"], result["new_revision"])

        self.ok(self.client.post("/admin/groups/user_group/users", headers=self.admin, json={"user_ids": ["editor"]}))
        self.set_permission("restricted", "user_group", "none")
        result = self.push(self.editor, self.item("child", "parent", encrypted_data="changed"))
        self.assertEqual(result["conflicts"], ["child"])

    def test_mixed_push_keeps_new_items_and_reports_stale_revisions(self):
        original = self.push(self.admin, self.item("shared"))["new_revision"]
        latest = self.push(self.admin, self.item("shared", base_revision=original, encrypted_data="latest"))["new_revision"]
        stale = self.push(self.admin, self.item("shared", base_revision=original, encrypted_data="stale"))
        self.assertEqual(stale["conflicts"], ["shared"])
        self.assertEqual(stale["new_revision"], latest)

        result = self.push(self.admin, self.item("shared", base_revision=original), self.item("new"))
        self.assertEqual(result["conflicts"], ["shared"])
        self.assertEqual(result["new_revision"], latest + 1)
        entries = self.entries()
        self.assertEqual(entries["shared"]["encrypted_data"], "latest")
        self.assertEqual(entries["shared"]["revision"], latest)
        self.assertEqual(entries["new"]["revision"], latest + 1)
        self.assertEqual(self.push(self.admin, self.item("shared", base_revision=0))["conflicts"], [])

    def test_concurrent_updates_from_the_same_revision_have_one_winner(self):
        original = self.push(self.admin, self.item("shared"))["new_revision"]

        with ThreadPoolExecutor(max_workers=2) as pool:
            writes = [pool.submit(self.push, self.admin, self.item("shared", base_revision=original, encrypted_data=data))
                      for data in ("first", "second")]
            results = [write.result() for write in writes]

        self.assertCountEqual([result["conflicts"] for result in results], [[], ["shared"]])
        self.assertEqual([result["new_revision"] for result in results], [original + 1, original + 1])

    def delegate_roles(self):
        self.enable_editor()
        self.ok(self.client.post("/admin/groups", headers=self.admin, json={
            "id": "delegated", "name": "Delegated", "can_manage_roles": True,
            "can_manage_users": True, "can_manage_settings": True,
        }))
        self.ok(self.client.put("/admin/users/editor/group", headers=self.admin, json={"group_id": "delegated"}))

    def test_delegated_role_cannot_change_superadmin_membership_or_status(self):
        self.delegate_roles()
        protected = [
            ("PUT", "/admin/users/editor/group", {"group_id": "admin_group"}),
            ("PUT", "/admin/users/admin/group", {"group_id": "user_group"}),
            ("POST", "/admin/groups/admin_group/users", {"user_ids": ["editor"]}),
            ("POST", "/admin/invite", {"user_id": "editor", "group_id": "admin_group"}),
            ("POST", "/admin/groups", {"id": "new-privileged", "name": "Privileged", "is_superadmin": True}),
            ("POST", "/admin/groups", {"id": "admin_group", "name": "Replace"}),
            ("DELETE", "/admin/groups/admin_group", None),
            ("DELETE", "/admin/users/admin", None),
        ]
        for method, path, body in protected:
            with self.subTest(method=method, path=path, body=body):
                response = self.client.request(method, path, headers=self.editor, json=body)
                self.assertEqual(response.status_code, 403, response.text)

        self.ok(self.client.post("/admin/invite", headers=self.editor,
                                 json={"user_id": "regular", "group_id": "user_group"}))
        self.assertTrue(self.ok(self.client.get("/sync/my_rights", headers=self.admin))["is_superadmin"])
        self.assertFalse(self.ok(self.client.get("/sync/my_rights", headers=self.editor))["is_superadmin"])
        self.ok(self.client.post("/admin/groups/admin_group/users", headers=self.admin,
                                 json={"user_ids": ["admin", "editor"]}))
        self.assertTrue(self.ok(self.client.get("/sync/my_rights", headers=self.editor))["is_superadmin"])

    def test_default_group_cannot_grant_superadmin_even_with_legacy_settings(self):
        self.delegate_roles()
        response = self.client.post("/admin/settings", headers=self.editor, json={
            "default_group_id": "admin_group", "audit_retention_days": 90, "deleted_retention_days": 30,
        })
        self.assertEqual(response.status_code, 400, response.text)
        with closing(sqlite3.connect(self.db_path)) as db, db:
            db.execute("UPDATE ServerSettings SET Value = 'admin_group' WHERE Key = 'DefaultGroupId'")

        regular = self.headers("regular")
        self.assertTrue(self.ok(self.client.get("/sync/my_rights", headers=regular))["is_pending"])
        self.ok(self.client.post("/admin/pending_users/regular/approve", headers=self.editor))
        self.assertFalse(self.ok(self.client.get("/sync/my_rights", headers=regular))["is_superadmin"])
        token = self.create_token()
        self.assertFalse(self.ok(self.client.get("/sync/my_rights", headers=token))["is_superadmin"])

    def test_a_revoked_central_session_stops_working_on_the_next_request(self):
        self.ok(self.client.get("/sync/revision", headers=self.admin))
        self.central_auth.revoked.add("admin")
        self.assertEqual(self.client.get("/sync/revision", headers=self.admin).status_code, 401)

    def test_websocket_rejects_anonymous_and_unapproved_users(self):
        self.assertTrue(self.ok(self.client.get("/sync/my_rights", headers=self.editor))["is_pending"])
        for headers in ({}, self.editor, self.headers("expired-central-session")):
            with self.subTest(headers=headers), self.assertRaises(WebSocketDisconnect) as error:
                with self.client.websocket_connect("/ws", headers=headers):
                    self.fail("An unauthorised socket was accepted")
            self.assertEqual(error.exception.code, 1008)

    def test_websocket_respects_revocation_before_notifying_an_existing_connection(self):
        self.enable_editor()
        with self.client.websocket_connect("/ws", headers=self.admin) as ws:
            result = self.push(self.admin, self.item("first"))
            self.assertEqual(ws.receive_json(), {"event": "new_revision", "revision": result["new_revision"]})
            self.central_auth.revoked.add("admin")
            self.push(self.editor, self.item("second"))
            with self.assertRaises(WebSocketDisconnect) as error:
                ws.receive_json()
            self.assertEqual(error.exception.code, 1008)

    def test_cleanup_rechecks_deleted_state_after_a_concurrent_restore(self):
        self.push(self.admin, self.item("restored", deleted=True), self.item("old", deleted=True))
        with closing(sqlite3.connect(self.db_path)) as db, db:
            db.execute("UPDATE Entities SET DeletedAt = '2000-01-01 00:00:00' WHERE Deleted = 1")

        async def restore_during_cleanup():
            cleanup_started = asyncio.Event()
            connect = tasks.connect_db

            @asynccontextmanager
            async def monitor_cleanup():
                async with connect() as db:
                    execute = db.execute

                    async def observed_execute(sql, *args):
                        if sql == "BEGIN IMMEDIATE":
                            cleanup_started.set()
                        return await execute(sql, *args)

                    with patch.object(db, "execute", observed_execute):
                        yield db

            async with database.connect_db() as restore:
                await restore.execute("BEGIN IMMEDIATE")
                await restore.execute("UPDATE Entities SET Deleted = 0, DeletedAt = NULL WHERE Id = 'restored'")
                with patch.object(tasks, "connect_db", monitor_cleanup):
                    cleanup = asyncio.create_task(tasks.cleanup_once())
                    try:
                        await asyncio.wait_for(cleanup_started.wait(), timeout=5)
                    finally:
                        await restore.commit()
                        await asyncio.wait_for(cleanup, timeout=15)

        asyncio.run(restore_during_cleanup())
        self.assertFalse(self.entries()["restored"]["deleted"])
        self.assertNotIn("old", self.entries())
        tombstones = self.ok(self.client.get("/sync/deleted", headers=self.admin))
        self.assertEqual([entry["id"] for entry in tombstones], ["old"])


if __name__ == "__main__":
    unittest.main()
