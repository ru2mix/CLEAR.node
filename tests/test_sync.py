from concurrent.futures import ThreadPoolExecutor
from contextlib import chdir, closing
from pathlib import Path
import asyncio
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from fastapi import FastAPI
from fastapi.testclient import TestClient
import httpx

import database
from routers import admin_groups, admin_system, admin_users, sync


class CentralAuth:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        pass

    async def get(self, url, *, headers, **options):
        username = headers["Authorization"].split()[-1]
        if username == "expired-central-session":
            return httpx.Response(401, json={"detail": "Session expired"})
        return httpx.Response(200, json={"username": username, "email": f"{username}@example.invalid"})


class SyncTests(unittest.TestCase):
    def setUp(self):
        temp = Path(self.enterContext(TemporaryDirectory()))
        self.db_path = temp / "database.db"
        self.enterContext(patch.object(database, "DB_PATH", str(self.db_path)))
        self.enterContext(patch("dependencies.httpx.AsyncClient", CentralAuth))
        self.addCleanup(sync.rights_cache.clear)
        self.addCleanup(sync.accessible_ids_cache.clear)
        self.addCleanup(sync.workspace_key_cache.clear)
        self.addCleanup(admin_users.auth_cache.clear)
        self.addCleanup(admin_system.tokens_cache.clear)

        with chdir(temp):
            asyncio.run(database.init_db())

        app = FastAPI()
        for module in (admin_groups, admin_system, admin_users, sync):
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


if __name__ == "__main__":
    unittest.main()
