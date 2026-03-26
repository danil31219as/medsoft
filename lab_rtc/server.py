import json
import uuid
from datetime import datetime, timezone, timedelta
from pathlib import Path

import jwt
from aiohttp import web
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

ACCESS_TOKEN_TTL = 60
REFRESH_TOKEN_TTL = 86400

KEYS_DIR = Path(__file__).parent / "keys"

USERS = {
    "doctor1": "pass1",
    "doctor2": "pass2",
}

rooms = {}
refresh_tokens = {}


def _load_or_generate_keys():
    KEYS_DIR.mkdir(exist_ok=True)
    priv_path = KEYS_DIR / "private.pem"
    pub_path = KEYS_DIR / "public.pem"

    if priv_path.exists() and pub_path.exists():
        private_key = serialization.load_pem_private_key(
            priv_path.read_bytes(), password=None
        )
        public_pem = pub_path.read_bytes()
    else:
        private_key = rsa.generate_private_key(
            public_exponent=65537, key_size=2048
        )
        priv_pem = private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        public_pem = private_key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        priv_path.write_bytes(priv_pem)
        pub_path.write_bytes(public_pem)

    return private_key, public_pem


PRIVATE_KEY, PUBLIC_PEM = _load_or_generate_keys()


def _issue_tokens(username: str):
    now = datetime.now(timezone.utc)
    jti = str(uuid.uuid4())

    access_payload = {
        "sub": username,
        "jti": jti,
        "iat": now,
        "exp": now + timedelta(seconds=ACCESS_TOKEN_TTL),
    }
    access_token = jwt.encode(access_payload, PRIVATE_KEY, algorithm="RS256")

    refresh_token = str(uuid.uuid4())
    refresh_tokens[refresh_token] = {
        "sub": username,
        "exp": now + timedelta(seconds=REFRESH_TOKEN_TTL),
    }

    return access_token, refresh_token


def _decode_access_token(token: str):
    try:
        return jwt.decode(token, PUBLIC_PEM, algorithms=["RS256"])
    except jwt.PyJWTError:
        return None


def _get_bearer_token(request):
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        return auth[7:]
    return None


async def login_handler(request):
    try:
        body = await request.json()
    except Exception:
        return web.json_response({"error": "invalid json"}, status=400)

    username = body.get("username", "")
    password = body.get("password", "")

    if USERS.get(username) != password:
        return web.json_response({"error": "invalid credentials"}, status=401)

    access_token, refresh_token = _issue_tokens(username)
    return web.json_response({
        "access_token": access_token,
        "refresh_token": refresh_token,
    })


async def refresh_handler(request):
    try:
        body = await request.json()
    except Exception:
        return web.json_response({"error": "invalid json"}, status=400)

    token = body.get("refresh_token", "")
    entry = refresh_tokens.pop(token, None)

    if entry is None:
        return web.json_response({"error": "invalid refresh token"}, status=401)

    if datetime.now(timezone.utc) > entry["exp"]:
        return web.json_response({"error": "refresh token expired"}, status=401)

    access_token, new_refresh = _issue_tokens(entry["sub"])
    return web.json_response({
        "access_token": access_token,
        "refresh_token": new_refresh,
    })


async def me_handler(request):
    token = _get_bearer_token(request)
    if not token:
        return web.json_response({"error": "missing token"}, status=401)

    payload = _decode_access_token(token)
    if payload is None:
        return web.json_response({"error": "invalid or expired token"}, status=401)

    return web.json_response({
        "username": payload["sub"],
        "token_id": payload["jti"],
        "request_date": datetime.now(timezone.utc).isoformat(),
    })


async def websocket_handler(request):
    token = request.query.get("token", "")
    payload = _decode_access_token(token)
    if payload is None:
        return web.json_response({"error": "unauthorized"}, status=401)

    room_id = request.query.get("room", "default")
    ws = web.WebSocketResponse()
    await ws.prepare(request)

    if room_id not in rooms:
        rooms[room_id] = []

    room = rooms[room_id]

    if len(room) >= 2:
        await ws.send_json({"type": "full"})
        await ws.close()
        return ws

    room.append(ws)

    await ws.send_json({"type": "joined", "count": len(room)})

    for peer in room:
        if peer is not ws and not peer.closed:
            await peer.send_json({"type": "peer_joined"})

    try:
        async for msg in ws:
            if msg.type == web.WSMsgType.TEXT:
                data = json.loads(msg.data)
                for peer in room:
                    if peer is not ws and not peer.closed:
                        await peer.send_json(data)
            elif msg.type == web.WSMsgType.ERROR:
                break
    finally:
        room.remove(ws)
        for peer in room:
            if not peer.closed:
                await peer.send_json({"type": "peer_left"})
        if not room:
            del rooms[room_id]

    return ws


app = web.Application()
app.router.add_post("/api/login", login_handler)
app.router.add_post("/api/refresh", refresh_handler)
app.router.add_get("/api/me", me_handler)
app.router.add_get("/ws", websocket_handler)
app.router.add_static("/", path="static", name="static")

if __name__ == "__main__":
    print("Server starting at http://localhost:8888")
    web.run_app(app, host="0.0.0.0", port=8888)
