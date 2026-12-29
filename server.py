"""Private two-player rendezvous and byte relay. No Minecraft protocol/auth edits."""
import asyncio, json, os, re, secrets, time
from aiohttp import web, WSMsgType
from dataclasses import dataclass

KEYS = {r: os.environ.get("FRIEND_"+r+"_KEY","") for r in ("A","B")}
CAP = int(os.environ.get("TRAFFIC_CAP_BYTES", str(128 * 1024 * 1024)))
MAX_FRAME=32800
used = 0
peers={}
session=None
lock=asyncio.Lock()
ID=re.compile(r"^[0-9a-f]{32}$")
@dataclass
class Peer:
    role:str
    ws:object
    name:str=""
    state:str="menu"
    share:bool=False
    last:float=0.0
@dataclass
class Session:
    id:str
    guest:str
    host:str
    ready:bool=False
    born:float=0.0

def other(role): return "B" if role=="A" else "A"
def configured(): return all(len(v)>=32 for v in KEYS.values()) and KEYS["A"]!=KEYS["B"]
async def send(peer, obj):
    if peer and not peer.ws.closed:
        await asyncio.wait_for(peer.ws.send_str(json.dumps(obj,ensure_ascii=False,separators=(",",":"))),5)
async def publish():
    for role, p in list(peers.items()):
        q=peers.get(other(role))
        await send(p,{"type":"peer","online":q is not None,"name":q.name if q else "",
                      "state":q.state if q else "offline","share":bool(q and q.share),
                      "limited":used>=CAP})
async def end(reason="closed"):
    global session
    s=session
    session=None
    if s:
        for role in (s.host,s.guest):
            try: await send(peers.get(role),{"type":"close","id":s.id,"reason":reason})
            except Exception: pass
async def control(p,data):
    global session
    t=data.get("type")
    if t=="presence":
        state=data.get("state")
        if state not in ("menu","world","multiplayer"): return
        p.state=state; p.name=str(data.get("name",""))[:32]
        p.share=state=="world" and data.get("share") is True
        if session and session.host==p.role and not p.share: await end("host_stopped")
        await publish()
    elif t=="join":
        ident=data.get("id","")
        if not isinstance(ident,str) or not ID.fullmatch(ident): return
        q=peers.get(other(p.role))
        if session or not q or not q.share or used>=CAP:
            await send(p,{"type":"close","id":ident,"reason":"unavailable"});return
        session=Session(ident,p.role,q.role,False,time.monotonic())
        await send(q,{"type":"join","id":ident})
    elif t=="ready" and session and p.role==session.host and data.get("id")==session.id:
        session.ready=True
        await send(peers.get(session.guest),{"type":"ready","id":session.id})
    elif t=="close" and session and data.get("id")==session.id and p.role in (session.host,session.guest):
        await end("closed")

async def binary(p,data):
    global used
    s=session
    if not s or not s.ready or len(data)<=32 or len(data)>MAX_FRAME: return
    if data[:32]!=s.id.encode() or p.role not in (s.guest,s.host): return
    if used+len(data)>CAP:
        used=CAP; await end("traffic_limit");await publish();return
    q=peers.get(other(p.role))
    if not q: await end();return
    used+=len(data)
    await asyncio.wait_for(q.ws.send_bytes(data),5)

async def handler(req):
    role=req.headers.get("X-Fullio-Role","")
    secret=req.headers.get("Authorization","").removeprefix("Bearer ")
    if not configured() or role not in KEYS or not secrets.compare_digest(secret,KEYS[role]):
        raise web.HTTPUnauthorized()
    ws=web.WebSocketResponse(heartbeat=25,compress=False,max_msg_size=MAX_FRAME+1,timeout=5)
    async with lock:
        if role in peers: raise web.HTTPConflict(text="Role already connected")
        await ws.prepare(req)
        p=Peer(role,ws,last=time.monotonic());peers[role]=p
        await publish()
    try:
        async for message in ws:
            async with lock:
                p.last=time.monotonic()
                if message.type==WSMsgType.TEXT:
                    if len(message.data)>2048: break
                    try: data=json.loads(message.data)
                    except (ValueError,TypeError): break
                    if not isinstance(data,dict): break
                    await control(p,data)
                elif message.type==WSMsgType.BINARY: await binary(p,message.data)
                elif message.type in (WSMsgType.ERROR, WSMsgType.CLOSE): break
    except (asyncio.TimeoutError,ConnectionError,RuntimeError): pass
    finally:
        async with lock:
            if peers.get(role) is p:
                peers.pop(role)
                if session and role in (session.host,session.guest): await end("peer_offline")
                try: await publish()
                except Exception: pass
        await ws.close()
    return ws

async def tick(app):
    while True:
        await asyncio.sleep(2)
        async with lock:
            if session and not session.ready and time.monotonic()-session.born>15: await end("timeout")
            for p in list(peers.values()):
                if time.monotonic()-p.last>25: asyncio.create_task(p.ws.close())
async def lifecycle(app):
    task=asyncio.create_task(tick(app))
    yield
    task.cancel()
    await asyncio.gather(task,return_exceptions=True)
    for p in list(peers.values()): await p.ws.close()
async def health(req):
    return web.json_response({"ok":configured(),"protocol":1},status=200 if configured() else 503)
app=web.Application(client_max_size=4096)
app.router.add_get("/healthz",health)
app.router.add_get("/v1/friends",handler)
app.cleanup_ctx.append(lifecycle)
if __name__=="__main__":
    if not configured(): raise SystemExit("Set distinct FRIEND_A_KEY and FRIEND_B_KEY, minimum 32 chars")
    web.run_app(app,host=os.getenv("BIND_HOST","0.0.0.0"),port=int(os.getenv("PORT","10000")),access_log=None)
