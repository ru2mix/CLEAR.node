import asyncio

from fastapi import APIRouter, HTTPException, WebSocket, WebSocketDisconnect

from database import connect_db
from dependencies import verify_credentials
from utils import get_user_id

router = APIRouter(tags=["WebSocket"])


class RevisionNotifications:
    def __init__(self):
        self.ready = asyncio.Event()
        self.pending = {}

    def publish(self, message):
        # A revision is a hint to pull changes. Only the latest hint of each type matters.
        self.pending[message["event"]] = message
        self.ready.set()

    async def receive(self):
        await self.ready.wait()
        messages = list(self.pending.values())
        self.pending.clear()
        self.ready.clear()
        return messages


class ConnectionManager:
    def __init__(self):
        self.subscribers = set()

    def subscribe(self):
        notifications = RevisionNotifications()
        self.subscribers.add(notifications)
        return notifications

    def unsubscribe(self, notifications):
        self.subscribers.discard(notifications)

    async def broadcast(self, message):
        for notifications in self.subscribers:
            notifications.publish(message)


manager = ConnectionManager()


async def may_receive_updates(websocket):
    authorization = websocket.headers.get("authorization")
    if not authorization:
        return False

    async with connect_db() as db:
        try:
            user = await verify_credentials(authorization, db, websocket.app.state.auth_client)
        except HTTPException as error:
            if error.status_code == 503:
                raise
            return False
        c = await db.execute("SELECT IsApproved, IsActive FROM Users WHERE Id = ?", (get_user_id(user),))
        row = await c.fetchone()
        return bool(row and row[0] and (row[1] is None or row[1]))


async def wait_for_disconnect(websocket):
    while True:
        await websocket.receive_text()


async def send_updates(websocket, notifications):
    while True:
        messages = await notifications.receive()
        try:
            allowed = await may_receive_updates(websocket)
        except HTTPException:
            await websocket.close(code=1013)
            return
        if not allowed:
            await websocket.close(code=1008)
            return
        for message in messages:
            await websocket.send_json(message)


@router.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    if not await may_receive_updates(websocket):
        await websocket.close(code=1008)
        return

    notifications = manager.subscribe()
    tasks = []
    try:
        await websocket.accept()
        tasks = [asyncio.create_task(wait_for_disconnect(websocket)),
                 asyncio.create_task(send_updates(websocket, notifications))]
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            task.result()
    except (WebSocketDisconnect, OSError):
        pass
    finally:
        manager.unsubscribe(notifications)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
