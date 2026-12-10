from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager, chdir, closing
from pathlib import Path
import asyncio
import os
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import AsyncMock, patch

from fastapi import FastAPI, WebSocketDisconnect
from fastapi.testclient import TestClient
from starlette.testclient import WebSocketDenialResponse
import httpx

import database
import tasks
import ws_router
from routers import admin_groups, admin_system, admin_users, sync


class CentralAuth:
    def __init__(self):
        self.revoked = {"expired-central-session"}
        self.outages = {}
        self.identities = {}

    async def get(self, url, *, headers, **options):
        username = headers["Authorization"].split()[-1]
        if username in self.outages:
            status = self.outages[username]
            if status is None:
                raise httpx.ConnectError("simulated outage", request=httpx.Request("GET", url))
            return httpx.Response(status, json={"detail": "Temporary outage"})
        if username in self.revoked:
            return httpx.Response(401, json={"detail": "Session expired"})
        identity = self.identities.get(username, {"username": username, "email": f"{username}@example.invalid"})
        return httpx.Response(200, json=identity)


class NodeTestCase(unittest.TestCase):
    def setUp(self):
        temp = Path(self.enterContext(TemporaryDirectory()))
        self.db_path = temp / "database.db"
        self.enterContext(patch.object(database, "DB_PATH", str(self.db_path)))
        self.enterContext(patch.dict(os.environ, {"CLEAR_NODE_BOOTSTRAP_USER": "admin"}))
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

class BootstrapTests(NodeTestCase):
    def test_an_empty_node_requires_a_configured_admin(self):
        with patch.dict(os.environ, {"CLEAR_NODE_BOOTSTRAP_USER": ""}):
            response = self.client.get("/sync/my_rights", headers=self.admin)
        self.assertEqual(response.status_code, 403, response.text)
        with closing(sqlite3.connect(self.db_path)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM Users").fetchone()[0], 0)

    def test_email_only_identity_can_bootstrap_and_malformed_identity_is_retryable(self):
        self.central_auth.identities["admin"] = {"username": None, "email": "admin@example.invalid"}
        self.central_auth.identities["editor"] = {"username": None}
        unavailable = self.client.get("/sync/my_rights", headers=self.editor)
        self.assertEqual(unavailable.status_code, 503)
        with patch.dict(os.environ, {"CLEAR_NODE_BOOTSTRAP_USER": "admin@example.invalid"}):
            self.assertTrue(self.ok(self.client.get("/sync/my_rights", headers=self.admin))["is_superadmin"])

    def test_concurrent_first_requests_only_grant_the_named_admin(self):
        response = self.client.get("/sync/my_rights", headers=self.editor)
        self.assertEqual(response.status_code, 403, response.text)
        with ThreadPoolExecutor(max_workers=3) as pool:
            first = [pool.submit(self.client.get, "/sync/my_rights", headers=headers)
                     for headers in (self.admin, self.editor, self.admin)]
            replies = [request.result() for request in first]
        for reply in (replies[0], replies[2]):
            self.assertTrue(self.ok(reply)["is_superadmin"])
        if replies[1].status_code == 200:
            self.assertTrue(replies[1].json()["is_pending"])
        else:
            self.assertEqual(replies[1].status_code, 403, replies[1].text)
        with closing(sqlite3.connect(self.db_path)) as db:
            owners = db.execute("SELECT UserId FROM UserGroups WHERE GroupId = 'admin_group'").fetchall()
            self.assertEqual(owners, [("admin",)])


class SyncTests(NodeTestCase):
    def setUp(self):
        super().setUp()
        self.assertTrue(self.ok(self.client.get("/sync/my_rights", headers=self.admin))["is_superadmin"])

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

    def test_stale_revision_rejects_the_whole_batch_without_deletion_ids(self):
        original = self.push(self.admin, self.item("shared"))["new_revision"]
        latest = self.push(self.admin, self.item("shared", base_revision=original, encrypted_data="latest"))["new_revision"]
        response = self.client.post("/sync/push", headers=self.admin, json={"entities": [
            self.item("new"), self.item("shared", base_revision=original, encrypted_data="stale"),
        ]})
        self.assertEqual(response.status_code, 409, response.text)
        self.assertEqual(response.json(), {
            "detail": {"code": "stale_revision", "id": "shared", "current_revision": latest},
        })
        entries = self.entries()
        self.assertEqual(entries["shared"]["encrypted_data"], "latest")
        self.assertEqual(entries["shared"]["revision"], latest)
        self.assertNotIn("new", entries)
        self.assertEqual(self.push(self.admin, self.item("shared", base_revision=0))["new_revision"], latest + 1)

    def test_concurrent_updates_from_the_same_revision_have_one_winner(self):
        original = self.push(self.admin, self.item("shared"))["new_revision"]

        def write(data):
            return self.client.post("/sync/push", headers=self.admin, json={
                "entities": [self.item("shared", base_revision=original, encrypted_data=data)],
            })

        with ThreadPoolExecutor(max_workers=2) as pool:
            responses = list(pool.map(write, ("first", "second")))

        accepted, rejected = sorted(responses, key=lambda response: response.status_code)
        self.assertEqual(self.ok(accepted), {"status": "ok", "new_revision": original + 1, "conflicts": []})
        self.assertEqual(rejected.status_code, 409, rejected.text)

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

    def test_cannot_remove_the_last_active_approved_superadmin(self):
        self.ok(self.client.get("/sync/my_rights", headers=self.admin))
        self.enable_editor()
        protected = [
            ("POST", "/admin/groups/admin_group/users", {"user_ids": []}),
            ("POST", "/admin/groups/admin_group/users", {"user_ids": ["unknown-user"]}),
            ("POST", "/admin/groups", {"id": "admin_group", "name": "Replace"}),
            ("DELETE", "/admin/groups/admin_group", None),
            ("PUT", "/admin/users/admin/group", {"group_id": "user_group"}),
            ("DELETE", "/admin/users/admin", None),
            ("DELETE", "/admin/pending_users/admin", None),
        ]
        for method, path, body in protected:
            with self.subTest(method=method, path=path, body=body):
                response = self.client.request(method, path, headers=self.admin, json=body)
                self.assertEqual(response.status_code, 409, response.text)
                self.assertEqual(self.ok(self.client.get("/admin/groups/admin_group/users", headers=self.admin)),
                                 ["admin"])

        self.ok(self.client.post("/admin/groups/admin_group/users", headers=self.admin, json={"user_ids": ["editor"]}))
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

    def test_cleanup_retains_the_ancestors_of_live_restricted_records(self):
        self.enable_editor()
        self.push(self.admin, self.item("restricted"), self.item("nested", "restricted"),
                  self.item("kept", "nested"))
        self.set_permission("restricted", "user_group", "read")
        self.push(self.admin, self.item("restricted", deleted=True), self.item("nested", deleted=True))

        with closing(sqlite3.connect(self.db_path)) as db, db:
            db.execute("UPDATE Entities SET DeletedAt = '2000-01-01 00:00:00' WHERE Deleted = 1")
        asyncio.run(tasks.cleanup_once())
        self.assertTrue(self.entries()["restricted"]["deleted"])
        self.assertTrue(self.entries()["nested"]["deleted"])
        self.assertFalse(self.entries()["kept"]["deleted"])
        ids = self.ok(self.client.get("/sync/accessible_ids", headers=self.editor))
        self.assertNotIn("kept", ids)
        entries = self.ok(self.client.get("/sync/pull", headers=self.editor))
        self.assertNotIn("kept", [entry["id"] for entry in entries])

        self.push(self.admin, self.item("kept", deleted=True))
        with closing(sqlite3.connect(self.db_path)) as db, db:
            db.execute("UPDATE Entities SET DeletedAt = '2000-01-01 00:00:00' WHERE Deleted = 1")
        asyncio.run(tasks.cleanup_once())
        deleted = self.ok(self.client.get("/sync/deleted", headers=self.admin))
        self.assertCountEqual([row["id"] for row in deleted], ["restricted", "nested", "kept"])

    def test_legacy_orphans_require_admin_repair(self):
        self.enable_editor()
        self.push(self.admin, self.item("legacy"))
        with closing(sqlite3.connect(self.db_path)) as db, db:
            db.execute("UPDATE Entities SET FolderId = 'missing' WHERE Id = 'legacy'")
        ids = self.ok(self.client.get("/sync/accessible_ids", headers=self.editor))
        self.assertNotIn("legacy", ids)
        entries = self.ok(self.client.get("/sync/pull", headers=self.editor))
        self.assertNotIn("legacy", [entry["id"] for entry in entries])
        self.assertEqual(self.push(self.editor, self.item("legacy"))["conflicts"], ["legacy"])
        self.assertEqual(self.push(self.admin, self.item("legacy"))["conflicts"], [])
        self.assertIn("legacy", self.ok(self.client.get("/sync/accessible_ids", headers=self.editor)))

    def test_admin_writes_require_existing_parents_without_cycles(self):
        result = self.push(self.admin, self.item("child", "parent"), self.item("parent"))
        self.assertEqual(result["conflicts"], [])
        bad = self.push(self.admin, self.item("parent", "child"), self.item("orphan", "unknown"))
        self.assertEqual(bad["conflicts"], ["parent", "orphan"])
        self.assertEqual(bad["new_revision"], result["new_revision"])
        with closing(sqlite3.connect(self.db_path)) as db, db:
            db.execute("UPDATE Entities SET FolderId = 'child' WHERE Id = 'parent'")
        self.set_permission("parent", "user_group", "read")
        self.assertEqual(self.push(self.admin, self.item("parent"))["conflicts"], [])

    def test_auth_outages_are_retryable(self):
        for status in (None, 429, 500, 503):
            with self.subTest(status=status):
                self.central_auth.outages["admin"] = status
                response = self.client.get("/sync/revision", headers=self.admin)
                self.assertEqual(response.status_code, 503, response.text)

        with self.assertRaises(WebSocketDenialResponse) as error:
            with self.client.websocket_connect("/ws", headers=self.admin):
                self.fail("A connection was accepted during an auth outage")
        self.assertEqual(error.exception.status_code, 503)
        self.central_auth.outages.clear()
        self.ok(self.client.get("/sync/revision", headers=self.admin))

    def test_rights_retry_recovers_from_a_transient_auth_outage(self):
        healthy = httpx.Response(200, json={"username": "admin", "email": "admin@example.invalid"})
        for failure in (httpx.ConnectError("unavailable"), httpx.Response(503)):
            with self.subTest(failure=failure), patch.object(
                self.central_auth, "get", new_callable=AsyncMock, side_effect=[failure, healthy]
            ) as verify:
                rights = self.ok(self.client.get("/sync/my_rights", headers=self.admin))
                self.assertTrue(rights["is_superadmin"])
                self.assertEqual(verify.await_count, 2)

    def test_rights_retry_never_accepts_an_unverified_session(self):
        for status, expected, attempts in ((401, 401, 1), (503, 503, 2)):
            with self.subTest(status=status), patch.object(
                self.central_auth, "get", new_callable=AsyncMock, return_value=httpx.Response(status)
            ) as verify:
                response = self.client.get("/sync/my_rights", headers=self.admin)
                self.assertEqual(response.status_code, expected, response.text)
                self.assertEqual(verify.await_count, attempts)

    def test_websocket_outage_requests_a_retry_without_rejecting_the_token(self):
        self.enable_editor()
        with self.client.websocket_connect("/ws", headers=self.admin) as ws:
            self.central_auth.outages["admin"] = 503
            self.push(self.editor, self.item("notify"))
            with self.assertRaises(WebSocketDisconnect) as error:
                ws.receive_json()
            self.assertEqual(error.exception.code, 1013)
        self.central_auth.outages.clear()
        self.ok(self.client.get("/sync/revision", headers=self.admin))

    def test_push_rolls_back_if_its_audit_entry_cannot_be_written(self):
        item = self.item("atomic")
        with patch.object(sync, "log_event", AsyncMock(side_effect=RuntimeError("simulated audit failure"))), \
                 patch.object(sync.manager, "broadcast", AsyncMock()) as broadcast:
            response = self.client.post("/sync/push", headers=self.admin, json={"entities": [item]})
            self.assertEqual(response.status_code, 500, response.text)
            broadcast.assert_not_called()
        self.assertNotIn("atomic", self.entries())
        self.assertEqual(self.ok(self.client.get("/sync/revision", headers=self.admin))["revision"], 0)
        self.assertEqual(self.push(self.admin, item)["conflicts"], [])

    def test_wipe_sets_retention_and_notifies_data_and_admin_subscribers(self):
        self.push(self.admin, self.item("first"), self.item("second"))
        with patch.object(sync.manager, "broadcast", AsyncMock()) as broadcast:
            self.ok(self.client.delete("/admin/wipe", headers=self.admin))
        self.assertEqual([call.args[0]["event"] for call in broadcast.await_args_list],
                         ["new_revision", "admin_revision"])
        revision = self.ok(self.client.get("/sync/revision", headers=self.admin))["revision"]
        self.assertEqual(broadcast.await_args_list[0].args[0]["revision"], revision)
        with closing(sqlite3.connect(self.db_path)) as db, db:
            self.assertEqual(db.execute("SELECT Deleted FROM Entities WHERE Id = 'root'").fetchone(), (0,))
            self.assertEqual(db.execute("SELECT COUNT(*) FROM Entities WHERE Deleted = 1 AND DeletedAt IS NOT NULL").fetchone(), (2,))
            db.execute("UPDATE Entities SET DeletedAt = '2000-01-01 00:00:00' WHERE Deleted = 1")
        asyncio.run(tasks.cleanup_once())
        self.assertNotIn("first", self.entries())
        self.assertNotIn("second", self.entries())

    def test_upgrade_fills_the_retention_timestamp_for_legacy_wipes(self):
        self.push(self.admin, self.item("legacy-wipe", deleted=True))
        with closing(sqlite3.connect(self.db_path)) as db, db:
            db.execute("UPDATE Entities SET DeletedAt = NULL WHERE Id = 'legacy-wipe'")
        with chdir(self.db_path.parent):
            asyncio.run(database.init_db())
        with closing(sqlite3.connect(self.db_path)) as db:
            timestamp = db.execute("SELECT DeletedAt FROM Entities WHERE Id = 'legacy-wipe'").fetchone()[0]
        self.assertIsNotNone(timestamp)


if __name__ == "__main__":
    unittest.main()
