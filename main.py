import os, re, copy, time, uuid, hashlib, secrets, asyncio
from datetime import datetime, timedelta
from decimal import Decimal, ROUND_HALF_UP
import httpx
from fastapi import FastAPI, HTTPException, Depends, Header
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

E = os.getenv
API_BASE = E("JSONBIN_API_BASE", "https://jsonbinbro.onrender.com/api")
BIN_ID, BIN_KEY = E("JSONBIN_BIN_ID"), E("JSONBIN_API_KEY")
PRIVATE = E("JSONBIN_PRIVATE", "true").lower() != "false"
SA_ID = E("SUPER_ADMIN_ID", "superadmin")
SA_PW = E("SUPER_ADMIN_PASSWORD", "SuperAdmin4140#")
SALE_COST, START_UNITS = 20, 100
DEFAULT_IMAGE_LIMIT = int(E("DEFAULT_IMAGE_LIMIT", "5"))   # product photos allowed for each NEW account; the Super Administrator can change it per account
SYS = {"max_tx": 20000, "copies": 1, "footer": "Thanks for purchasing from us today. Please come back.", "lang": "en", "currency": "NGN"}
CURRENCIES = ("NGN", "PESO", "USD", "EUR", "GBP", "KES", "GHS")
KEYS = {"users": {}, "company": {}, "system": {}, "products": {}, "sales": [], "purchases": [], "misc": [], "deleted": [], "counters": {}, "documents": [], "doc_counters": {}, "blocks": []}

app = FastAPI(title="StarCoder Online")
lock = asyncio.Lock()   # serialises every write -> data integrity (run with ONE worker)
DB, SESS = {}, {}
LISTS = ("sales", "purchases", "misc", "deleted", "documents")   # append/remove-only record lists


def _snap():
    """Snapshot of everything a write can touch. One level of copies is enough: records are flat dicts (users also hold a small perms dict)."""
    d = {k: {a: dict(b) for a, b in DB[k].items()} for k in ("company", "system", "products", "counters", "doc_counters")}
    d["users"] = {a: {**b, "perms": dict(b.get("perms", {}))} for a, b in DB["users"].items()}
    for k in LISTS: d[k] = DB[k][:]
    d["blocks"] = DB["blocks"][:]   # ticket-number blocks reserved by offline devices
    return d


class Tx:
    """All-or-nothing write. Takes the lock, snapshots the data, and puts EVERYTHING back if anything inside fails:
    a validation error, a bug, or a failed save. A request that ends in an error therefore never changes data."""
    async def __aenter__(self):
        await lock.acquire(); self.s = _snap(); return self
    async def __aexit__(self, et, ev, tb):
        try:
            if et is not None:
                for k, v in self.s.items(): DB[k] = v
        finally: lock.release()
        return False



def now(): return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
def hp(pw, salt=None):
    salt = salt or secrets.token_hex(8)
    return salt + "$" + hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), 100000).hex()
def chk(pw, h): return secrets.compare_digest(hp(pw, h.split("$")[0]), h)
def num(x, d=0):
    try: return float(x)
    except Exception: return d


async def save():
    if not BIN_ID: return
    async with httpx.AsyncClient(timeout=30) as c:
        r = await c.put(f"{API_BASE}/bins/{BIN_ID}", params={"api_key": BIN_KEY},
                        json={"data": DB, "name": "StarCoder Online", "is_private": PRIVATE})
        if r.status_code >= 400:
            print("JSONBinBro save failed", r.status_code, r.text)
            raise HTTPException(502, "Storage save failed")


def backfill_seq():
    """Tickets made before numbering existed get daily numbers too (by UTC day, in time order); the counter then continues from there."""
    old = sorted((s for s in DB["sales"] if "seq" not in s), key=lambda s: s["ts"]); per = {}
    for s in old:
        k = (s["tenant"], s["ts"][:10]); per[k] = per.get(k, 0) + 1; s["seq"], s["day"] = per[k], k[1]
    for (t, d), n in per.items():
        c = DB["counters"].get(t)
        if not c or d > c["day"] or (d == c["day"] and n > c["n"]): DB["counters"][t] = {"day": d, "n": n}
    return bool(old)


@app.on_event("startup")
async def boot():
    global DB
    d = None
    if BIN_ID:  # refuse to start on a failed load, so we never overwrite real data with an empty DB
        async with httpx.AsyncClient(timeout=30) as c:
            r = await c.get(f"{API_BASE}/bins/{BIN_ID}", params={"api_key": BIN_KEY})
            if r.status_code == 404: d = None          # brand-new bin: start empty
            elif r.status_code >= 400: raise RuntimeError(f"JSONBinBro load failed {r.status_code}: {r.text}")
            else:
                d = r.json()
                d = d.get("data", d) if isinstance(d, dict) else None
    DB = d if d and "users" in d else {}
    for k, v in KEYS.items(): DB.setdefault(k, type(v)())
    moved = False
    for sy in DB["system"].values():   # the previous default (50,000) is too high for this storage design: companies still on it move to 20,000
        if sy.get("max_tx") == 50000: sy["max_tx"] = 20000; moved = True
    if backfill_seq() or moved: await save()
    if SA_ID not in DB["users"]:
        DB["users"][SA_ID] = {"id": SA_ID, "name": "Super Administrator", "role": "super", "pw": hp(SA_PW),
                              "active": True, "tenant": None, "wallet": 0, "perms": {}}
        await save()


# ---------- auth helpers ----------
def me(authorization: str = Header("")):
    u = DB["users"].get(SESS.get(authorization))
    if not u or not u["active"]: raise HTTPException(401, "Please log in")
    if u["tenant"] and not DB["users"][u["tenant"]]["active"]: raise HTTPException(403, "Account deactivated")
    return u
def can(u, p): return u["role"] == "admin" or bool(u["perms"].get(p))
def admin(u=Depends(me)):
    if u["role"] != "admin": raise HTTPException(403, "Administrators only")
    return u
def sup(u=Depends(me)):
    if u["role"] != "super": raise HTTPException(403, "Super administrator only")
    return u
def stk(u=Depends(me)):
    if u["role"] not in ("admin", "semi"): raise HTTPException(403, "Not permitted")
    return u
def usr(u=Depends(me)):
    if u["role"] == "user" or not can(u, "users"): raise HTTPException(403, "Not permitted")
    return u
def ledger_ok(u=Depends(me)):
    if u["role"] == "user" or not can(u, "reports"): raise HTTPException(403, "Not permitted")
    return u


def tzm(x):
    """Browser time-zone offset in minutes (JavaScript getTimezoneOffset: UTC minus local), so "today" means the user's own day."""
    try: return max(-840, min(840, int(x)))
    except Exception: return 0
def local_day(ts, tz): return (datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ") - timedelta(minutes=tz)).strftime("%Y-%m-%d")
def sales_today(u, tz):
    """Sales made today (local day): administrators/semi-administrators see every user's sales, normal users only their own."""
    t, today = u["tenant"], local_day(now(), tz)
    d = datetime.strptime(today, "%Y-%m-%d"); near = {(d + timedelta(days=k)).strftime("%Y-%m-%d") for k in (-1, 0, 1)}
    every = u["role"] in ("admin", "semi")
    return sum(1 for s in DB["sales"] if s["tenant"] == t and s["ts"][:10] in near and (every or s["seller"] == u["id"]) and local_day(s["ts"], tz) == today)


def img_limit(t): return DB["users"].get(t, {}).get("image_limit")   # None = unlimited
def img_used(t): return sum(1 for p in DB["products"].values() if p["tenant"] == t and p.get("image"))
def img_slot(t, pending=0):
    """Raises unless this account may put a photo on one more product."""
    lim = img_limit(t)
    if lim is not None and img_used(t) + pending + 1 > lim:
        raise HTTPException(400, f"Image limit reached ({lim} products). Ask the platform administrator to raise it.")


def info(u, tz=0):
    t = u["tenant"]; root = DB["users"].get(t); tot = rev = 0
    for s in DB["sales"]:
        if s["tenant"] == t:
            tot += 1
            if s.get("flags") and not s.get("reviewed"): rev += 1
    return {"user": {**{k: u[k] for k in ("id", "name", "role", "perms")}, "tenant": u["tenant"]},
            "company": DB["company"].get(t, {}), "system": DB["system"].get(t, SYS),
            "wallet": root["wallet"] if root else 0,
            "sales_count": sales_today(u, tz) if t else 0,            # today's sales for this user's view
            "sales_total": tot, "review_count": rev if u["role"] == "admin" else 0,   # offline sales an Administrator still has to look at
            "image_limit": root.get("image_limit") if root else None, "images_used": img_used(t) if root else 0}   # all stored transactions (clean-up alert)


def new_user(first, last, pw, role, tenant, perms=None):
    if not (first and last and pw): raise HTTPException(400, "First name, last name and password are required")
    if len(pw) < 6: raise HTTPException(400, "Password must be at least 6 characters")
    base = (first + "." + last).lower().replace(" ", ""); uid, n = base, 1
    while uid in DB["users"]: n += 1; uid = f"{base}{n}"
    DB["users"][uid] = {"id": uid, "name": f"{first} {last}", "role": role, "pw": hp(pw), "active": True,
                        "tenant": tenant or uid, "wallet": START_UNITS if role == "admin" and not tenant else 0,
                        "perms": perms or {}, "created": now()}
    if role == "admin" and not tenant: DB["users"][uid]["image_limit"] = DEFAULT_IMAGE_LIMIT
    return uid


@app.post("/api/signup")
async def signup(b: dict):
    f, l, pw, cf, co = [str(b.get(k, "")).strip() for k in ("first", "last", "password", "confirm", "company")]
    if not co: raise HTTPException(400, "Company name is required")
    if pw != cf: raise HTTPException(400, "Passwords do not match")
    async with Tx():
        uid = new_user(f, l, pw, "admin", None)
        DB["company"][uid] = {"name": co, "address": "", "phone": "", "email": "", "logo": "", "show_logo": True, "vat": 0}
        es = b.get("lang") == "es"   # Spanish defaults: pesos + Spanish receipt footer
        DB["system"][uid] = dict(SYS, **({"lang": "es", "currency": "PESO", "footer": "Gracias por su compra. Vuelva pronto."} if es else {}))
        await save()
    return {"id": uid}


@app.post("/api/login")
async def login(b: dict, x_tz: str = Header("0")):
    u = DB["users"].get(str(b.get("id", "")).strip().lower())
    if not u or not chk(str(b.get("password", "")), u["pw"]): raise HTTPException(401, "Invalid user ID or password")
    if not u["active"]: raise HTTPException(403, "Account deactivated")
    if u["tenant"] and not DB["users"][u["tenant"]]["active"]: raise HTTPException(403, "Company account deactivated")
    t = secrets.token_hex(24); SESS[t] = u["id"]
    return {"token": t, **info(u, tzm(x_tz))}


@app.get("/api/me")
def whoami(u=Depends(me), x_tz: str = Header("0")): return info(u, tzm(x_tz))


# ---------- users ----------
@app.get("/api/users")
def users(u=Depends(usr)):
    return [{k: x[k] for k in ("id", "name", "role", "active", "perms")} for x in DB["users"].values() if x["tenant"] == u["tenant"]]


@app.post("/api/users")
async def add_user(b: dict, u=Depends(usr)):
    role = b.get("role")
    if role not in ("admin", "semi", "user"): raise HTTPException(400, "Bad role")
    if role == "admin" and u["role"] != "admin": raise HTTPException(403, "Only administrators can create administrators")
    async with Tx():
        uid = new_user(str(b.get("first", "")).strip(), str(b.get("last", "")).strip(), str(b.get("password", "")), role, u["tenant"],
                       {k: bool(b.get("perms", {}).get(k)) for k in ("reports", "users", "delete_last", "invoices")})
        await save()
    return {"id": uid}


@app.patch("/api/users/{uid}")
async def patch_user(uid: str, b: dict, u=Depends(usr)):
    async with Tx():
        x = DB["users"].get(uid)
        if not x or x["tenant"] != u["tenant"] or uid in (u["id"], u["tenant"]): raise HTTPException(404, "Not found")
        if x["role"] == "admin" and u["role"] != "admin": raise HTTPException(403, "Not permitted")
        if "active" in b: x["active"] = bool(b["active"])
        if "perms" in b: x["perms"] = {k: bool(b["perms"].get(k)) for k in ("reports", "users", "delete_last", "invoices")}
        await save()
    return {"ok": True}


@app.put("/api/users/{uid}")
async def edit_user(uid: str, b: dict, u=Depends(usr)):
    async with Tx():
        x = DB["users"].get(uid)
        if not x or x["tenant"] != u["tenant"]: raise HTTPException(404, "Not found")
        if x["role"] == "admin" and u["role"] != "admin": raise HTTPException(403, "Not permitted")
        first, last, pw, role = (str(b.get(k) or "").strip() for k in ("first", "last", "password", "role"))
        if first or last:
            if not (first and last): raise HTTPException(400, "Enter both first and last name")
            x["name"] = f"{first} {last}"
        if pw:
            if len(pw) < 6: raise HTTPException(400, "Password must be at least 6 characters")
            x["pw"] = hp(pw)
            if uid != u["id"]:   # force the edited user to log in again with the new password
                for tok in [k for k, v in SESS.items() if v == uid]: del SESS[tok]
        if role and role != x["role"]:
            if uid in (u["id"], u["tenant"]): raise HTTPException(400, "You cannot change your own role or the main administrator's")
            if role not in ("admin", "semi", "user"): raise HTTPException(400, "Bad role")
            if role == "admin" and u["role"] != "admin": raise HTTPException(403, "Only administrators can make administrators")
            x["role"] = role
        await save()
    return {"ok": True}


@app.delete("/api/users/{uid}")
async def del_user(uid: str, u=Depends(usr)):
    async with Tx():
        x = DB["users"].get(uid)
        if not x or x["tenant"] != u["tenant"] or uid in (u["id"], u["tenant"]): raise HTTPException(404, "Not found")
        if x["role"] == "admin" and u["role"] != "admin": raise HTTPException(403, "Not permitted")
        del DB["users"][uid]; await save()
    return {"ok": True}


# ---------- products & purchases ----------
def clean(b, t):
    code, name = str(b.get("code", "")).strip(), str(b.get("name", "")).strip()
    if not code or not name: raise HTTPException(400, "Product code and name are required")
    return {"code": code, "name": name, "desc": b.get("desc") or name, "cost": num(b.get("cost")),
            "ptype": "float" if b.get("ptype") == "float" else "discrete", "price": num(b.get("price")),
            "w1": num(b.get("w1")), "w2": num(b.get("w2")), "discount": num(b.get("discount")),
            "supplier": b.get("supplier", ""), "phone": b.get("phone", ""),
            "min": num(b.get("min"), 5), "max": num(b.get("max"), 20), "image": b.get("image", ""), "tenant": t}


def add_purchase(u, p, qty, cost, supplier):
    p["qty"] = round(p["qty"] + qty, 3)
    DB["purchases"].append({"id": uuid.uuid4().hex[:8], "tenant": u["tenant"], "ts": now(), "by": u["id"], "code": p["code"],
                            "name": p["name"], "qty": qty, "cost": cost, "total": round(qty * cost, 2), "supplier": supplier})


@app.get("/api/products")
def products(u=Depends(me)):
    hide = ("cost", "supplier", "phone") if u["role"] == "user" else ()
    return [{k: v for k, v in p.items() if k not in hide} for p in DB["products"].values() if p["tenant"] == u["tenant"]]


@app.post("/api/products")
async def add_product(b: dict, u=Depends(stk)):
    t = u["tenant"]; p = clean(b, t); key = f"{t}:{p['code']}"
    async with Tx():
        if key in DB["products"]: raise HTTPException(400, "Product code already exists")
        q = num(b.get("qty"))
        if q < 0: raise HTTPException(400, "Quantity cannot be negative")
        p["image"] = str(p["image"] or "")[:500]
        if p["image"]: img_slot(t)
        p["qty"] = 0; DB["products"][key] = p
        if q > 0: add_purchase(u, p, q, p["cost"], p["supplier"])   # new product = new purchase transaction
        await save()
    return p


@app.put("/api/products/{code}")
async def edit_product(code: str, b: dict, u=Depends(stk)):
    t = u["tenant"]
    async with Tx():
        old = DB["products"].get(f"{t}:{code}")
        if not old: raise HTTPException(404, "Not found")
        p = clean({**b, "code": code}, t); p["qty"] = old["qty"]
        if b.get("qty") not in (None, ""):
            q = num(b.get("qty"), -1)
            if q < 0: raise HTTPException(400, "Quantity cannot be negative")
            if abs(q - old["qty"]) > 1e-9:   # a real change of the stock figure: only the Administrator may make it
                if u["role"] != "admin": raise HTTPException(403, "Only the Administrator can change a product's quantity")
                if p["ptype"] == "discrete" and q != int(q): raise HTTPException(400, "Whole quantities only for this product")
                p["qty"] = round(q, 3)
        new_img = "" if b.get("remove_image") else (str(b.get("image") or "")[:500] or old.get("image", ""))
        if new_img and not old.get("image"): img_slot(t)    # replacing or keeping a photo costs nothing; adding the first one needs a free slot
        p["image"] = new_img
        DB["products"][f"{t}:{code}"] = p; await save()
    return p


@app.delete("/api/products/{code}")
async def delete_product(code: str, u=Depends(admin)):
    async with Tx():
        if not DB["products"].pop(f"{u['tenant']}:{code}", None): raise HTTPException(404, "Not found")
        await save()
    return {"deleted": code}


@app.post("/api/purchases")
async def purchase(b: dict, u=Depends(stk)):
    async with Tx():
        p = DB["products"].get(f"{u['tenant']}:{b.get('code')}")
        q = num(b.get("qty"))
        if not p or q <= 0: raise HTTPException(400, "Choose a product and a positive quantity")
        if p["ptype"] == "discrete" and q != int(q): raise HTTPException(400, "Whole quantities only for this product")
        c = num(b.get("cost"), p["cost"]); p["cost"] = c
        add_purchase(u, p, q, c, b.get("supplier") or p["supplier"]); await save()
    return {"ok": True}


@app.post("/api/misc")
async def misc(b: dict, u=Depends(stk)):
    if b.get("type") not in ("income", "expense") or num(b.get("amount")) <= 0: raise HTTPException(400, "Invalid entry")
    async with Tx():
        DB["misc"].append({"id": uuid.uuid4().hex[:8], "tenant": u["tenant"], "ts": (b.get("date") or now()[:10]) + "T00:00:00Z",
                           "type": b["type"], "amount": num(b["amount"]), "note": b.get("note", ""), "by": u["id"]})
        await save()
    return {"ok": True}


@app.get("/api/deleted")
def deleted_log(u=Depends(admin)): return [x for x in DB["deleted"] if x["tenant"] == u["tenant"]]


@app.get("/api/ledger")
def ledger(u=Depends(ledger_ok)):
    t = u["tenant"]
    return {"purchases": [x for x in DB["purchases"] if x["tenant"] == t], "misc": [x for x in DB["misc"] if x["tenant"] == t]}


# ---------- sales ----------
def log_delete(u, method, restocked, sale=None, summary=None):
    """Audit trail: every deleted transaction is kept, with full sale details, for the administrator."""
    DB["deleted"].append({"id": uuid.uuid4().hex[:8], "tenant": u["tenant"], "ts": now(), "by": u["id"], "by_name": u["name"],
                          "method": method, "restocked": restocked, "sale": sale, "summary": summary})


@app.post("/api/sales")
async def sell(b: dict, u=Depends(me), x_tz: str = Header("0")):
    t = u["tenant"]
    if u["role"] == "super": raise HTTPException(403, "Not permitted")
    pay = b.get("payment", "cash")
    if pay not in ("cash", "card", "transfer"): raise HTTPException(400, "Bad payment type")
    cid = str(b.get("cid") or "")[:64]
    async with Tx():
        root = DB["users"][t]
        if cid:
            dup = next((s for s in reversed(DB["sales"]) if s["tenant"] == t and s.get("cid") == cid), None)
            if dup: return {"sale": dup, "wallet": root["wallet"], "duplicate": True}
        if root["wallet"] < SALE_COST: raise HTTPException(402, "Insufficient wallet units. Please top up to continue selling.")
        vat = num(DB["company"].get(t, {}).get("vat"))
        items, left, sub = [], {}, 0
        for it in b.get("items", []):
            p = DB["products"].get(f"{t}:{it.get('code')}")
            if not p: raise HTTPException(400, "Unknown product")
            q = num(it.get("qty"))
            if q <= 0 or (p["ptype"] == "discrete" and q != int(q)): raise HTTPException(400, f"Invalid quantity for {p['name']}")
            left[p["code"]] = left.get(p["code"], p["qty"]) - q
            if left[p["code"]] < 0: raise HTTPException(400, f"Insufficient stock: {p['name']}")
            tier = it.get("tier") if it.get("tier") in ("w1", "w2") and p[it.get("tier")] > 0 else "price"
            d = p["discount"] if it.get("disc") and p["discount"] > 0 else 0
            line = round(q * p[tier] * (1 - d / 100), 2); sub += line
            items.append({"code": p["code"], "name": p["name"], "qty": q, "price": p[tier], "disc": d, "line": line, "cost": p["cost"]})
        if not items: raise HTTPException(400, "Cart is empty")
        for c, q in left.items(): DB["products"][f"{t}:{c}"]["qty"] = round(q, 3)
        sub = round(sub, 2); tax = round(sub * vat / 100, 2)
        # daily ticket number: 1, 2, 3 ... for the whole company (all users), restarting at 1 each day; numbers are never reused
        day = local_day(now(), tzm(x_tz)); cnt = DB["counters"].setdefault(t, {"day": day, "n": 0})
        if day > cnt["day"]: cnt["day"], cnt["n"] = day, 0
        cnt["n"] += 1
        sale = {"id": uuid.uuid4().hex[:8].upper(), "tenant": t, "seller": u["id"], "seller_name": u["name"], "ts": now(), "seq": cnt["n"], "day": cnt["day"],
                "payment": pay, "items": items, "subtotal": sub, "vat": vat, "tax": tax, "total": round(sub + tax, 2), **({"cid": cid} if cid else {})}
        DB["sales"].append(sale); root["wallet"] -= SALE_COST
        await save()
    return {"sale": sale, "wallet": root["wallet"]}


# ---------- offline mode: ticket-number blocks, sync of sales made without a connection, review of what needs attention ----------
FMT = "%Y-%m-%dT%H:%M:%SZ"


@app.post("/api/tickets/reserve")
async def reserve_tickets(b: dict, u=Depends(me), x_tz: str = Header("0")):
    """A device reserves a block of ticket numbers while online, then numbers its offline sales from it. Unused numbers simply become gaps."""
    if u["role"] == "super": raise HTTPException(403, "Not permitted")
    n, dev, t = max(1, min(100, int(num(b.get("n"), 30)))), str(b.get("device") or "")[:40], u["tenant"]
    if not dev: raise HTTPException(400, "Device id is missing")
    if DB["system"].get(t, SYS).get("offline") is not True: raise HTTPException(403, "Offline mode is not switched on")
    async with Tx():
        day = local_day(now(), tzm(x_tz)); cnt = DB["counters"].setdefault(t, {"day": day, "n": 0})
        if day > cnt["day"]: cnt["day"], cnt["n"] = day, 0
        start = cnt["n"] + 1; cnt["n"] += n
        cut = (datetime.utcnow() - timedelta(days=14)).strftime("%Y-%m-%d")
        DB["blocks"] = [x for x in DB["blocks"] if x["day"] >= cut] + [{"tenant": t, "device": dev, "day": cnt["day"], "start": start, "end": start + n - 1}]
        await save()
    return {"day": cnt["day"], "start": start, "end": start + n - 1}


def sync_one(u, t, dev, o, known, ids, taken, root):
    """One offline sale. Everything is checked BEFORE anything changes. A paid sale is never thrown away for being inconvenient:
    stock shortages, different prices, a changed VAT rate etc. are accepted and flagged for the Administrator. Only malformed data is rejected."""
    if not isinstance(o, dict): raise HTTPException(400, "Sale is not valid")
    cid = str(o.get("cid") or "")[:64]
    if not cid: raise HTTPException(400, "Sale id is missing")
    if cid in known: return "duplicate", next(s for s in DB["sales"] if s["tenant"] == t and s.get("cid") == cid)
    seller = DB["users"].get(str(o.get("seller") or ""))
    if not seller or seller["tenant"] != t: raise HTTPException(400, "Unknown seller")
    if u["role"] == "user" and seller["id"] != u["id"]: raise HTTPException(403, "Not permitted")
    pay, raw, vat = o.get("payment"), o.get("items"), num(o.get("vat"), -1)
    if pay not in ("cash", "card", "transfer"): raise HTTPException(400, "Bad payment type")
    if not isinstance(raw, list) or not 1 <= len(raw) <= 100 or not 0 <= vat <= 100: raise HTTPException(400, "Sale is not valid")
    lines = []
    for it in raw:
        if not isinstance(it, dict) or not str(it.get("code") or ""): raise HTTPException(400, "Sale line is not valid")
        q, pr, dc = num(it.get("qty")), num(it.get("price"), -1), num(it.get("disc"))
        if q <= 0 or pr < 0 or not 0 <= dc <= 100: raise HTTPException(400, "Sale line is not valid")
        lines.append((it, str(it["code"]), q, pr, dc))
    flags, items, sub = [], [], 0.0
    for it, code, q, pr, dc in lines:
        p = DB["products"].get(f"{t}:{code}"); line = r2(q * pr * (1 - dc / 100)); sub += line
        if p:
            tier = it.get("tier") if it.get("tier") in ("w1", "w2") and p[it.get("tier")] > 0 else "price"
            if abs(pr - p[tier]) > 0.005 or abs(dc - (p["discount"] if it.get("dflag") and p["discount"] > 0 else 0)) > 0.005: flags.append({"t": "price", "name": p["name"]})
            p["qty"] = round(p["qty"] - q, 3)
            if p["qty"] < 0: flags.append({"t": "short", "name": p["name"], "n": min(q, -p["qty"])})   # accepted: the customer already has the goods
            items.append({"code": code, "name": p["name"], "qty": q, "price": pr, "disc": dc, "line": line, "cost": p["cost"]})
        else:
            nm = str(it.get("name") or code)[:120]; flags.append({"t": "gone", "name": nm})
            items.append({"code": code, "name": nm, "qty": q, "price": pr, "disc": dc, "line": line, "cost": 0})
    sub = r2(sub); tax = r2(sub * vat / 100); cv = num(DB["company"].get(t, {}).get("vat"))
    if abs(vat - cv) > 1e-9: flags.append({"t": "vat", "n": vat, "now": cv})
    dts, lo, hi = str(o.get("ts") or ""), (datetime.utcnow() - timedelta(days=45)).strftime(FMT), (datetime.utcnow() + timedelta(minutes=10)).strftime(FMT)
    ts = dts if _ists(dts) and lo <= dts <= hi else now()   # a wrong device clock never rewrites history
    if ts != dts: flags.append({"t": "time"})
    day, seq = str(o.get("day") or ""), int(num(o.get("seq"), 0))
    if not (day_ok(day) and seq > 0 and (day, seq) not in taken and any(x["tenant"] == t and x["device"] == dev and x["day"] == day and x["start"] <= seq <= x["end"] for x in DB["blocks"])):
        cnt = DB["counters"].setdefault(t, {"day": local_day(now(), 0), "n": 0}); cnt["n"] += 1; day, seq = cnt["day"], cnt["n"]; flags.append({"t": "ticket"})
    taken.add((day, seq))
    sid = str(o.get("id") or "").upper()
    if not re.fullmatch(r"[0-9A-F]{8}", sid) or sid in ids: sid = uuid.uuid4().hex[:8].upper()
    ids.add(sid); known.add(cid)
    sale = {"id": sid, "tenant": t, "seller": seller["id"], "seller_name": seller["name"], "ts": ts, "seq": seq, "day": day, "payment": pay, "items": items,
            "subtotal": sub, "vat": vat, "tax": tax, "total": r2(sub + tax), "cid": cid, "offline": True, "device": dev, "synced": now()}
    if flags: sale["flags"], sale["reviewed"] = flags, False
    DB["sales"].append(sale); root["wallet"] -= SALE_COST   # the wallet may go negative: the sale stays, selling is blocked until a top-up
    return "ok", sale


@app.post("/api/sync")
async def sync(b: dict, u=Depends(me)):
    if u["role"] == "super": raise HTTPException(403, "Not permitted")
    dev, rows, t = str(b.get("device") or "")[:40], b.get("sales"), u["tenant"]
    if not dev or not isinstance(rows, list) or not rows: raise HTTPException(400, "Nothing to sync")
    if len(rows) > 200: raise HTTPException(400, "Too many sales in one request (maximum 200)")
    out, added = [], 0
    async with Tx():   # one all-or-nothing batch; a repeated batch is harmless because every sale carries its own id
        root = DB["users"][t]
        known = {s["cid"] for s in DB["sales"] if s["tenant"] == t and s.get("cid")}
        ids = {s["id"] for s in DB["sales"] if s["tenant"] == t}
        taken = {(s["day"], s["seq"]) for s in DB["sales"] if s["tenant"] == t and "day" in s and "seq" in s}
        for o in rows:
            cid = str(o.get("cid") or "")[:64] if isinstance(o, dict) else ""
            try: st, s = sync_one(u, t, dev, o, known, ids, taken, root)
            except HTTPException as e: out.append({"cid": cid, "status": "rejected", "reason": e.detail}); continue
            added += st == "ok"; out.append({"cid": cid, "status": st, "id": s["id"], "seq": s["seq"], "flags": [f["t"] for f in s.get("flags", [])]})
        if added: await save()
    return {"results": out, "wallet": root["wallet"], "added": added}


@app.get("/api/review")
def review_list(u=Depends(admin)):
    return [{"id": s["id"], "seq": s.get("seq"), "day": s.get("day"), "ts": s["ts"], "seller": s["seller"], "seller_name": s["seller_name"], "total": s["total"], "flags": s["flags"]}
            for s in DB["sales"] if s["tenant"] == u["tenant"] and s.get("flags") and not s.get("reviewed")]


@app.post("/api/review/{sid}")
async def review_done(sid: str, u=Depends(admin)):
    async with Tx():
        s = next((x for x in DB["sales"] if x["id"] == sid and x["tenant"] == u["tenant"] and x.get("flags")), None)
        if not s: raise HTTPException(404, "Not found")
        old = dict(s); s.update(reviewed=True, reviewed_by=u["id"], reviewed_at=now())
        try: await save()
        except Exception:
            s.clear(); s.update(old); raise
    return {"ok": True}


@app.get("/api/sales")
def sales(u=Depends(me)):
    own = u["role"] == "user" or not can(u, "reports")   # normal users only ever see the sales made under their own account
    return [s for s in DB["sales"] if s["tenant"] == u["tenant"] and (not own or s["seller"] == u["id"])]


@app.delete("/api/sales/last")
async def delete_last(u=Depends(me)):
    if not can(u, "delete_last"): raise HTTPException(403, "Not permitted")
    async with Tx():
        mine = [s for s in DB["sales"] if s["tenant"] == u["tenant"] and (u["role"] == "admin" or s["seller"] == u["id"])]
        if not mine: raise HTTPException(404, "No transaction to delete")
        s = mine[-1]
        for i in s["items"]:
            p = DB["products"].get(f"{u['tenant']}:{i['code']}")
            if p: p["qty"] = round(p["qty"] + i["qty"], 3)
        DB["sales"].remove(s); log_delete(u, "last", True, s)
        await save()   # units are never refunded when a transaction is deleted
    return {"deleted": s["id"], "wallet": DB["users"][u["tenant"]]["wallet"]}


@app.post("/api/sales/delete")
async def delete_sales(b: dict, u=Depends(admin)):
    ids, t = set(map(str, b.get("ids", []))), u["tenant"]
    async with Tx():
        hit = [s for s in DB["sales"] if s["tenant"] == t and s["id"] in ids]
        if not hit: raise HTTPException(404, "No matching transactions")
        if b.get("restock"):
            for s in hit:
                for i in s["items"]:
                    p = DB["products"].get(f"{t}:{i['code']}")
                    if p: p["qty"] = round(p["qty"] + i["qty"], 3)
        for s in hit: log_delete(u, "selected", bool(b.get("restock")), s)
        DB["sales"] = [s for s in DB["sales"] if not (s["tenant"] == t and s["id"] in ids)]
        await save()
    return {"deleted": len(hit), "wallet": DB["users"][t]["wallet"]}


def cleanup_date(b):
    before = str(b.get("before", ""))
    if not day_ok(before): raise HTTPException(400, "Choose a date")
    return before


@app.post("/api/cleanup")
async def cleanup(b: dict, u=Depends(admin), x_tz: str = Header("0")):
    """Step 1: delete this company's sales before the chosen day (the user's own local day). Reports how many purchases match the same date, so the screen can offer step 2."""
    before, tz, t = cleanup_date(b), tzm(x_tz), u["tenant"]
    async with Tx():
        keep, gone = [], []
        for s in DB["sales"]: (gone if s["tenant"] == t and local_day(s["ts"], tz) < before else keep).append(s)
        if gone: log_delete(u, "cleanup", False, None, {"count": len(gone), "total": round(sum(s["total"] for s in gone), 2), "before": before})
        DB["sales"] = keep
        await save()
        waiting = sum(1 for p in DB["purchases"] if p["tenant"] == t and local_day(p["ts"], tz) < before)
    return {"deleted": len(gone), "purchases": waiting}


@app.post("/api/cleanup/purchases")
async def cleanup_purchases(b: dict, u=Depends(admin), x_tz: str = Header("0")):
    """Step 2 (only when the Administrator agrees): the same date criteria applied to registered purchases. Product quantities are not touched."""
    before, tz, t = cleanup_date(b), tzm(x_tz), u["tenant"]
    async with Tx():
        keep, gone = [], []
        for p in DB["purchases"]: (gone if p["tenant"] == t and local_day(p["ts"], tz) < before else keep).append(p)
        if gone: log_delete(u, "cleanup_purchases", False, None, {"count": len(gone), "total": round(sum(p["total"] for p in gone), 2), "before": before})
        DB["purchases"] = keep
        await save()
    return {"deleted": len(gone)}


# ---------- settings, backup ----------
@app.put("/api/settings")
async def settings(b: dict, u=Depends(admin), x_tz: str = Header("0")):
    t, c, s = u["tenant"], b.get("company", {}), b.get("system", {})
    async with Tx():
        DB["company"][t] = {k: str(c.get(k, "")) for k in ("name", "address", "phone", "email", "logo")} | {"vat": max(0, num(c.get("vat"))), "show_logo": bool(c.get("show_logo", True)), "invoice_notes": str(c.get("invoice_notes", ""))[:1000]}
        DB["system"][t] = {"max_tx": int(num(s.get("max_tx"), 20000)), "copies": max(1, int(num(s.get("copies"), 1))),
                           "footer": str(s.get("footer", SYS["footer"])),
                           "lang": s.get("lang") if s.get("lang") in ("en", "es") else DB["system"].get(t, SYS)["lang"],
                           "currency": s.get("currency") if s.get("currency") in CURRENCIES else DB["system"].get(t, SYS)["currency"],
                           "offline": DB["system"].get(t, SYS).get("offline") is True,
                           "bg": bool(s["bg"]) if "bg" in s else DB["system"].get(t, SYS).get("bg", True) is not False}   # saving other settings never changes the offline switch
        await save()
    return info(u, tzm(x_tz))


@app.put("/api/offline")
async def offline_switch(b: dict, u=Depends(admin), x_tz: str = Header("0")):
    """Only the Administrator can switch offline mode on or off for the company. Off is the default."""
    t = u["tenant"]
    async with Tx():
        DB["system"][t] = dict(DB["system"].get(t, SYS), offline=b.get("on") is True)
        await save()
    return info(u, tzm(x_tz))


@app.get("/api/backup")
def backup(u=Depends(admin)):
    t = u["tenant"]
    d = {k: [x for x in DB[k] if x["tenant"] == t] for k in ("sales", "purchases", "misc", "deleted", "documents")}
    d["products"] = [p for p in DB["products"].values() if p["tenant"] == t]
    d["company"], d["system"] = DB["company"].get(t), DB["system"].get(t)
    return d


RESTORE_MAX = 200000
def _isnum(x): return isinstance(x, (int, float)) and not isinstance(x, bool) and x == x
def _ists(x): return isinstance(x, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", x) is not None


def check_backup(b):
    """Looks at the WHOLE backup before anything is touched. Returns a list of problems; empty means it is safe to apply."""
    if not isinstance(b, dict): return ["this is not a StarCoder backup file"]
    errs = []
    def rows(k, check, unique="id"):
        v = b.get(k, [])
        if not isinstance(v, list): errs.append(f"{k}: must be a list"); return
        if len(v) > RESTORE_MAX: errs.append(f"{k}: too many records"); return
        seen = set()
        for i, r in enumerate(v, 1):
            if len(errs) >= 8: return
            if not isinstance(r, dict): errs.append(f"{k} #{i}: not a record"); continue
            p = check(r)
            if p: errs.append(f"{k} #{i}: {p}"); continue
            if unique and r.get(unique) in seen: errs.append(f"{k} #{i}: duplicate {unique}")
            seen.add(r.get(unique))
    items_ok = lambda its: isinstance(its, list) and all(isinstance(i, dict) and isinstance(i.get("code"), str) and _isnum(i.get("qty")) for i in its)
    rows("sales", lambda r: "bad id/date/seller" if not (isinstance(r.get("id"), str) and _ists(r.get("ts")) and isinstance(r.get("seller"), str)) else "bad items" if not items_ok(r.get("items")) else "bad total" if not _isnum(r.get("total")) else None)
    rows("purchases", lambda r: "bad id/date" if not (isinstance(r.get("id"), str) and _ists(r.get("ts"))) else "bad quantity/total" if not (_isnum(r.get("qty")) and _isnum(r.get("total"))) else None)
    rows("misc", lambda r: "bad id/date" if not (isinstance(r.get("id"), str) and _ists(r.get("ts"))) else "bad type/amount" if not (r.get("type") in ("income", "expense") and _isnum(r.get("amount"))) else None)
    rows("deleted", lambda r: "bad id/date" if not (isinstance(r.get("id"), str) and _ists(r.get("ts"))) else None)
    rows("documents", lambda r: "bad id/number/type" if not (isinstance(r.get("id"), str) and isinstance(r.get("number"), str) and r.get("type") in DOC_TYPES and isinstance(r.get("seq"), int)) else "bad lines/total" if not (isinstance(r.get("items"), list) and _isnum(r.get("total")) and isinstance(r.get("customer"), dict)) else None)
    def prod(r):
        if not (isinstance(r.get("code"), str) and r["code"].strip() and isinstance(r.get("name"), str) and r["name"].strip()): return "needs a product code and name"
        if any(k in r and not _isnum(r[k]) for k in ("cost", "price", "w1", "w2", "discount", "qty", "min", "max")): return "a number field is not a number"
        if "ptype" in r and r["ptype"] not in ("discrete", "float"): return "bad product type"
    rows("products", prod, "code")
    for k in ("company", "system"):
        if k in b and b[k] is not None and not isinstance(b[k], dict): errs.append(f"{k}: must be an object")
    return errs


def sane_company(d, cur):
    new = dict(cur)
    for k, n in (("name", 120), ("address", 200), ("phone", 40), ("email", 120), ("invoice_notes", 1000)):
        if isinstance(d.get(k), str): new[k] = d[k][:n]
    if isinstance(d.get("logo"), str) and (d["logo"] == "" or d["logo"].startswith("https://")): new["logo"] = d["logo"][:500]
    if _isnum(d.get("vat")) and 0 <= d["vat"] <= 100: new["vat"] = float(d["vat"])
    if isinstance(d.get("show_logo"), bool): new["show_logo"] = d["show_logo"]
    return new
def sane_system(d, cur):
    new = dict(cur)
    if _isnum(d.get("max_tx")) and d["max_tx"] >= 1: new["max_tx"] = int(d["max_tx"])
    if _isnum(d.get("copies")) and 1 <= d["copies"] <= 10: new["copies"] = int(d["copies"])
    if isinstance(d.get("footer"), str): new["footer"] = d["footer"][:200]
    if d.get("lang") in ("en", "es"): new["lang"] = d["lang"]
    if d.get("currency") in CURRENCIES: new["currency"] = d["currency"]
    return new


@app.post("/api/restore")
async def restore(b: dict, u=Depends(admin)):
    t = u["tenant"]; errs = check_backup(b)
    if errs: raise HTTPException(400, "Backup file is damaged: " + "; ".join(errs[:5]))   # nothing has been touched
    lim, n_img = img_limit(t), sum(1 for p in b.get("products", []) if p.get("image"))
    if lim is not None and n_img > lim: raise HTTPException(400, f"Image limit reached ({lim} products). The backup has photos on {n_img} products.")
    async with Tx():
        for k in LISTS:
            DB[k] = [x for x in DB[k] if x["tenant"] != t] + [dict(x, tenant=t) for x in b.get(k, [])]
        DB["products"] = {k: v for k, v in DB["products"].items() if v["tenant"] != t}
        for p in b.get("products", []):
            q = clean(p, t); q["qty"] = num(p.get("qty")); DB["products"][f"{t}:{q['code']}"] = q
        if isinstance(b.get("company"), dict): DB["company"][t] = sane_company(b["company"], DB["company"].get(t, {}))
        if isinstance(b.get("system"), dict): DB["system"][t] = sane_system(b["system"], DB["system"].get(t, SYS))
        # numbering never falls behind what was restored: no duplicate ticket or document numbers afterwards
        backfill_seq()   # backups made before ticket numbers existed get them now
        mine = [s for s in DB["sales"] if s["tenant"] == t and "day" in s]
        if mine:
            day = max(s["day"] for s in mine); n = max(s["seq"] for s in mine if s["day"] == day); c = DB["counters"].get(t)
            if not c or day > c["day"] or (day == c["day"] and n > c["n"]): DB["counters"][t] = {"day": day, "n": n}
        cnt = DB["doc_counters"].setdefault(t, {})
        for d in DB["documents"]:
            if d["tenant"] == t: cnt[d["type"]] = max(cnt.get(d["type"], 0), d.get("seq", 0))
        await save()
    return {"ok": True}


# ---------- administrator import tool (Excel / JSON rows sent by the browser) ----------
IMPORT_MAX = 2000
ALIASES = {   # accepted column names, normalised: lower-case letters and digits only
    "company": {"name": ["name", "companyname", "company", "businessname"], "address": ["address"], "phone": ["phone", "telephone", "tel"],
                "email": ["email", "emailaddress"], "vat": ["vat", "vatpercent", "tax"], "logo": ["logo", "logourl"], "show_logo": ["showlogo", "uselogo"]},
    "system": {"max_tx": ["maxtx", "maxtransactions", "maximumnumberoftransactions"], "copies": ["copies", "receiptcopies"],
               "footer": ["footer", "receiptfooter"], "lang": ["lang", "language"], "currency": ["currency"]},
    "users": {"id": ["id", "userid"], "first": ["first", "firstname"], "last": ["last", "lastname"], "password": ["password"], "role": ["role"],
              "reports": ["reports", "viewreports"], "users": ["users", "createusers"], "delete_last": ["deletelast", "deletelasttransaction"], "invoices": ["invoices", "createinvoices"],
              "active": ["active", "status"]},
    "products": {"code": ["code", "productcode", "barcode", "sku"], "name": ["name", "productname"], "desc": ["desc", "description", "productdescription"],
                 "cost": ["cost", "costprice", "unitcost"], "ptype": ["ptype", "type", "producttype"], "price": ["price", "salesprice", "sellingprice"],
                 "w1": ["w1", "wholesale1", "wholesaleprice1"], "w2": ["w2", "wholesale2", "wholesaleprice2"], "discount": ["discount", "discountpercent"],
                 "qty": ["qty", "quantity", "initialquantity", "stock"], "supplier": ["supplier", "suppliername"], "phone": ["phone", "supplierphone"],
                 "min": ["min", "minstock", "minimumstock"], "max": ["max", "maxstock", "maximumstock"], "image": ["image", "imageurl", "photo"]}}
ROLES = {"admin": "admin", "administrator": "admin", "semi": "semi", "semiadmin": "semi", "semiadministrator": "semi", "user": "user", "normal": "user", "normaluser": "user"}


def nk(s): return re.sub(r"[^a-z0-9]", "", str(s).lower())
def pick(nr, typ, f):
    for a in ALIASES[typ][f]:
        v = nr.get(a)
        if v is not None and str(v).strip() != "": return v
    return None
def txt(x, n=200):
    if x is None: return ""
    if isinstance(x, float) and x.is_integer(): x = int(x)
    return str(x).strip()[:n]
def flt(x, label, lo=0, hi=None):
    if isinstance(x, (int, float)) and not isinstance(x, bool): v = float(x)
    else:
        try: v = float(re.sub(r"[^\d.\-]", "", str(x)))
        except ValueError: raise ValueError(f"{label}: must be a number")
    if v != v or v < lo or (hi is not None and v > hi):
        raise ValueError(f"{label}: must be between {lo:g} and {hi:g}" if hi is not None else f"{label}: must be {lo:g} or more")
    return v
def tf(x, label="Yes/No"):
    if x is None: return None
    s = str(x).strip().lower()
    if s in ("1", "true", "yes", "y", "x", "active", "on"): return True
    if s in ("0", "false", "no", "n", "off", "disabled", "inactive"): return False
    raise ValueError(f"{label}: Yes/No value expected")


def imp_product(u, t, nr, mode, seen, dry):
    P = lambda f: pick(nr, "products", f)
    D = lambda f, d: d if P(f) is None else P(f)
    code, name = txt(P("code"), 60), txt(P("name"), 120)
    if not code or not name: return "error", "Product code and name are required", code or name or "-"
    if code in seen: return "error", "Duplicate code in file", code
    seen.add(code)
    try:
        cost, price, w1, w2 = (flt(D(f, 0), l) for f, l in (("cost", "Cost"), ("price", "Price"), ("w1", "Wholesale price #1"), ("w2", "Wholesale price #2")))
        disc = flt(D("discount", 0), "Discount", 0, 100)
        mn, mx = flt(D("min", 5), "Min stock"), flt(D("max", 20), "Max stock")
        if mx < mn: raise ValueError("Max stock: must be at least Min stock")
        pt = nk(D("ptype", "discrete"))
        if pt in ("discrete", "whole", "unit", "units", "integer"): pt = "discrete"
        elif pt in ("float", "fractional", "fraction", "decimal", "weight", "volume"): pt = "float"
        else: raise ValueError("Type: must be discrete or fractional")
        qty = flt(D("qty", 0), "Initial quantity")
        if pt == "discrete" and qty != int(qty): raise ValueError("Initial quantity: must be a whole number")
        img = txt(P("image"), 500)
        if img and not img.startswith("https://"): raise ValueError("Image: must be an https link")
    except ValueError as e: return "error", str(e), code
    key = f"{t}:{code}"; old = DB["products"].get(key)
    if old and mode != "update": return "skip", "Already exists", code
    if img and not (old and old.get("image")):   # a photo on a product that has none needs a free slot
        lim = img_limit(t)
        if lim is not None and img_used(t) + (sum(1 for x in seen if isinstance(x, tuple)) if dry else 0) + 1 > lim: return "error", "Image: limit reached for this account", code
        if dry: seen.add(("img", code))
    f = {"code": code, "name": name, "cost": cost, "ptype": pt, "price": price, "w1": w1, "w2": w2, "discount": disc,
         "supplier": txt(P("supplier"), 120), "phone": txt(P("phone"), 40), "min": mn, "max": mx, "tenant": t}
    if not dry:
        if old:
            DB["products"][key] = {**old, **f, "desc": txt(P("desc"), 300) or old.get("desc") or name, "image": img or old.get("image", "")}
        else:
            p = DB["products"][key] = {**f, "desc": txt(P("desc"), 300) or name, "image": img, "qty": 0}
            if qty > 0: add_purchase(u, p, qty, cost, f["supplier"])   # opening stock is recorded as a purchase
    return ("update" if old else "add"), "", code


def imp_user(u, t, nr, mode, seen, dry):
    P = lambda f: pick(nr, "users", f)
    uid = txt(P("id"), 80).lower(); first, last, pw = txt(P("first"), 60), txt(P("last"), 60), txt(P("password"), 100)
    try:
        role = None
        if P("role") is not None:
            role = ROLES.get(nk(P("role")))
            if not role: raise ValueError("Role: must be administrator, semi or user")
        flags = {k: tf(P(k), l) for k, l in (("reports", "Reports"), ("users", "Create users"), ("delete_last", "Delete last transaction"), ("invoices", "Invoices"))}
        active = tf(P("active"), "Active")
        if pw and len(pw) < 6: raise ValueError("Password: must be at least 6 characters")
        if bool(first) != bool(last): raise ValueError("First and last name are required")
    except ValueError as e: return "error", str(e), uid or f"{first} {last}".strip() or "-"
    if uid:
        if uid in seen: return "error", "Duplicate User ID in file", uid
        seen.add(uid)
        x = DB["users"].get(uid)
        if not x or x["tenant"] != t: return "error", "User ID not found (leave blank to create a new user)", uid
        if mode != "update": return "skip", "Already exists", uid
        if uid in (u["id"], t) and ((role and role != x["role"]) or active is False):
            return "error", "You cannot change your own role, or deactivate yourself", uid
        if not dry:
            if first: x["name"] = f"{first} {last}"
            if role: x["role"] = role
            if active is not None: x["active"] = active
            x["perms"] = {**x["perms"], **{k: v for k, v in flags.items() if v is not None}}
            if pw:
                x["pw"] = hp(pw)
                for tok in [k for k, v in SESS.items() if v == uid and uid != u["id"]]: del SESS[tok]
        return "update", "", uid
    if not (first and last and pw): return "error", "First and last name and a password are required", f"{first} {last}".strip() or "-"
    if not dry:
        new = new_user(first, last, pw, role or "user", t, {k: bool(v) for k, v in flags.items()})
        if active is False: DB["users"][new]["active"] = False
        return "add", "", new
    return "add", "", f"{first}.{last}".lower().replace(" ", "")


def imp_company(u, t, nr, mode, seen, dry):
    G = lambda f: pick(nr, "company", f)
    try:
        vat = flt(G("vat"), "VAT", 0, 100) if G("vat") is not None else None
        email, logo = txt(G("email"), 120), txt(G("logo"), 500)
        if email and "@" not in email: raise ValueError("Email: not valid")
        if logo and not logo.startswith("https://"): raise ValueError("Logo: must be an https link")
        sl = tf(G("show_logo"), "Show logo")
    except ValueError as e: return "error", str(e), "-"
    cur = DB["company"].get(t, {}); new = dict(cur)
    for f, v in (("name", txt(G("name"), 120)), ("address", txt(G("address"), 200)), ("phone", txt(G("phone"), 40)), ("email", email), ("logo", logo)):
        if v: new[f] = v
    if vat is not None: new["vat"] = vat
    if sl is not None: new["show_logo"] = sl
    if new == cur: return "skip", "Nothing to import", cur.get("name", "-")
    if not dry: DB["company"][t] = new
    return "update", "", new.get("name", "-")


def imp_system(u, t, nr, mode, seen, dry):
    G = lambda f: pick(nr, "system", f)
    try:
        mt = int(flt(G("max_tx"), "Max transactions", 1)) if G("max_tx") is not None else None
        cp = int(flt(G("copies"), "Receipt copies", 1, 10)) if G("copies") is not None else None
        lang = nk(G("lang")) if G("lang") is not None else None
        if lang in ("english", "inglés", "ingles"): lang = "en"
        if lang in ("spanish", "español", "espanol"): lang = "es"
        if lang is not None and lang not in ("en", "es"): raise ValueError("Language: must be en or es")
        cur_ = txt(G("currency"), 10).upper() if G("currency") is not None else None
        if cur_ is not None and cur_ not in CURRENCIES: raise ValueError("Currency: not supported")
    except ValueError as e: return "error", str(e), "-"
    cur = DB["system"].get(t, SYS); new = dict(cur)
    for k, v in (("max_tx", mt), ("copies", cp), ("footer", txt(G("footer"), 200) or None), ("lang", lang), ("currency", cur_)):
        if v is not None: new[k] = v
    if new == cur: return "skip", "Nothing to import", "-"
    if not dry: DB["system"][t] = new
    return "update", "", new.get("currency", "-")


HANDLERS = {"products": imp_product, "users": imp_user, "company": imp_company, "system": imp_system}


@app.post("/api/import")
async def import_data(b: dict, u=Depends(admin)):
    typ = b.get("type")
    if typ not in HANDLERS: raise HTTPException(400, "Unknown import type")
    rows = b.get("rows"); rows = [rows] if isinstance(rows, dict) else rows
    if not isinstance(rows, list) or not rows: raise HTTPException(400, "No rows found in the file")
    if len(rows) > IMPORT_MAX: raise HTTPException(400, f"Too many rows (maximum {IMPORT_MAX} per import)")
    mode, dry, t = ("update" if b.get("mode") == "update" else "add"), bool(b.get("dry_run")), u["tenant"]
    if typ in ("company", "system"): rows = rows[:1]   # these are single records
    out, summ = [], {"add": 0, "update": 0, "skip": 0, "error": 0}
    async with Tx():
        seen = set()
        for i, r in enumerate(rows, 1):
            st, msg, lab = ("error", "Row is not valid", "-") if not isinstance(r, dict) else HANDLERS[typ](u, t, {nk(k): v for k, v in r.items()}, mode, seen, dry)
            summ[st] += 1; out.append({"row": i, "status": st, "msg": msg, "label": lab})
        if not dry and (summ["add"] or summ["update"]): await save()
    return {"dry_run": dry, "summary": summ, "rows": out[:500], "total": len(out)}



# ---------- invoices and quotations ----------
DOC_TYPES = ("invoice", "quote")
def docs_ok(u=Depends(me)):
    if u["role"] == "super" or not can(u, "invoices"): raise HTTPException(403, "Not permitted")
    return u
def r2(x):   # money rounding: half-up, identical to the browser's, so the on-screen total always equals the saved total
    return float(Decimal(str(round(x, 6))).quantize(Decimal("0.01"), ROUND_HALF_UP))
def day_ok(x): return isinstance(x, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", x) is not None


def clean_doc(b):
    cu = b.get("customer") or {}; name = str(cu.get("name", "")).strip()[:120]
    if not name: raise HTTPException(400, "Customer name is required")
    raw = b.get("items") or []
    if not raw: raise HTTPException(400, "Add at least one line item")
    if len(raw) > 100: raise HTTPException(400, "Too many lines (maximum 100)")
    items, sub = [], 0.0
    for it in raw:
        desc = str(it.get("desc", "")).strip()[:200]
        if not desc: raise HTTPException(400, "Each line needs a description")
        q, pr, dc = num(it.get("qty")), num(it.get("price")), num(it.get("disc"))
        if q <= 0: raise HTTPException(400, "Quantity must be greater than 0")
        if pr < 0: raise HTTPException(400, "Unit price cannot be negative")
        if not 0 <= dc <= 100: raise HTTPException(400, "Discount must be between 0 and 100")
        line = r2(q * pr * (1 - dc / 100)); sub += line
        items.append({"desc": desc, "qty": q, "price": pr, "disc": dc, "line": line})
    vat = num(b.get("vat"))
    if not 0 <= vat <= 100: raise HTTPException(400, "VAT must be between 0 and 100")
    date, due = str(b.get("date", "")), str(b.get("due") or "")
    if not day_ok(date) or (due and not day_ok(due)): raise HTTPException(400, "Enter a valid date")
    sub = r2(sub); tax = r2(sub * vat / 100)
    return {"customer": {"name": name, "address": str(cu.get("address", ""))[:200], "phone": str(cu.get("phone", ""))[:40], "email": str(cu.get("email", ""))[:120]},
            "date": date, "due": due, "items": items, "vat": vat, "subtotal": sub, "tax": tax, "total": r2(sub + tax), "notes": str(b.get("notes", ""))[:1000]}


@app.get("/api/documents")
def list_docs(u=Depends(docs_ok)):
    see_all = u["role"] in ("admin", "semi")   # normal users only see the documents they made themselves
    return [d for d in DB["documents"] if d["tenant"] == u["tenant"] and (see_all or d["by"] == u["id"])]


@app.post("/api/documents")
async def create_doc(b: dict, u=Depends(docs_ok)):
    typ, t = b.get("type"), u["tenant"]
    if typ not in DOC_TYPES: raise HTTPException(400, "Bad document type")
    body = clean_doc(b)
    async with Tx():
        cnt = DB["doc_counters"].setdefault(t, {}); cnt[typ] = cnt.get(typ, 0) + 1   # numbers are never reused
        sy = DB["system"].get(t, SYS); es = sy.get("lang") == "es"
        pre = {"invoice": "FAC" if es else "INV", "quote": "COT" if es else "QUO"}[typ]
        d = {"id": uuid.uuid4().hex[:8].upper(), "tenant": t, "type": typ, "seq": cnt[typ], "number": f"{pre}-{cnt[typ]:04d}", "ts": now(),
             "by": u["id"], "by_name": u["name"], "currency": sy.get("currency", "NGN"), **body}
        DB["documents"].append(d)
        await save()
    return d


@app.put("/api/documents/{did}")
async def edit_doc(did: str, b: dict, u=Depends(docs_ok)):
    body = clean_doc(b)
    async with Tx():
        d = next((x for x in DB["documents"] if x["id"] == did and x["tenant"] == u["tenant"]), None)
        if not d or not (u["role"] == "admin" or d["by"] == u["id"]): raise HTTPException(404, "Not found")
        old = dict(d); d.update(body, edited=now())
        try: await save()
        except Exception:
            d.clear(); d.update(old); raise
    return d


@app.delete("/api/documents/{did}")
async def delete_doc(did: str, u=Depends(docs_ok)):
    async with Tx():
        d = next((x for x in DB["documents"] if x["id"] == did and x["tenant"] == u["tenant"]), None)
        if not d or not (u["role"] == "admin" or d["by"] == u["id"]): raise HTTPException(404, "Not found")
        DB["documents"].remove(d)
        await save()
    return {"deleted": did}


# ---------- super administrator ----------
@app.get("/api/accounts")
def accounts(u=Depends(sup)):
    """One row per company for the Super Administrator's dashboard: wallet, status, photo limit and simple activity counts (never the business data itself)."""
    cutoff = (datetime.utcnow() - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
    sales, users, prods = {}, {}, {}
    for s in DB["sales"]:
        a = sales.setdefault(s["tenant"], [0, 0, ""]); a[0] += 1
        if s["ts"] >= cutoff: a[1] += 1
        if s["ts"] > a[2]: a[2] = s["ts"]
    for x in DB["users"].values():
        if x["tenant"]: users[x["tenant"]] = users.get(x["tenant"], 0) + 1
    for p in DB["products"].values(): prods[p["tenant"]] = prods.get(p["tenant"], 0) + 1
    out = []
    for x in DB["users"].values():
        if x["role"] == "admin" and x["tenant"] == x["id"]:
            s = sales.get(x["id"], [0, 0, ""])
            out.append({"id": x["id"], "name": x["name"], "company": DB["company"].get(x["id"], {}).get("name", ""), "wallet": x["wallet"], "active": x["active"],
                        "image_limit": x.get("image_limit"), "images_used": img_used(x["id"]), "sales_total": s[0], "sales_30d": s[1], "last_sale": s[2] or None,
                        "users": users.get(x["id"], 0), "products": prods.get(x["id"], 0), "created": x.get("created")})
    return out


@app.post("/api/accounts/{uid}/active")
async def acc_active(uid: str, b: dict, u=Depends(sup)):
    async with Tx():
        x = DB["users"].get(uid)
        if not x or x["role"] != "admin": raise HTTPException(404, "Not found")
        x["active"] = bool(b.get("active")); await save()
    return {"ok": True}


@app.post("/api/accounts/{uid}/delete")
async def acc_delete(uid: str, b: dict, u=Depends(sup)):
    """Permanently removes a DEACTIVATED company account and everything that belongs to it. The Super Administrator must type the account id to confirm."""
    async with Tx():
        x = DB["users"].get(uid)
        if not x or x["role"] != "admin" or x["tenant"] != uid: raise HTTPException(404, "Not found")
        if x["active"]: raise HTTPException(400, "Deactivate the account first")
        if str(b.get("confirm", "")).strip().lower() != uid: raise HTTPException(400, "Type the account ID to confirm")
        gone = [k for k, v in DB["users"].items() if v["tenant"] == uid]
        for k in gone: del DB["users"][k]
        for tok in [k for k, v in SESS.items() if v in gone]: del SESS[tok]
        for k in ("company", "system", "counters", "doc_counters"): DB[k].pop(uid, None)
        DB["products"] = {k: v for k, v in DB["products"].items() if v.get("tenant") != uid and not k.startswith(uid + ":")}
        for k in ("sales", "purchases", "misc", "deleted", "documents", "blocks"): DB[k] = [r for r in DB[k] if r.get("tenant") != uid]
        await save()
    return {"deleted": uid, "users": len(gone)}


@app.post("/api/accounts/{uid}/images")
async def set_image_limit(uid: str, b: dict, u=Depends(sup)):
    v = b.get("limit")
    if v in (None, "", "unlimited"): lim = None
    else:
        try: lim = int(float(v))
        except Exception: raise HTTPException(400, "Enter a whole number of 0 or more, or choose Unlimited")
        if lim < 0 or lim > 1000000: raise HTTPException(400, "Enter a whole number of 0 or more, or choose Unlimited")
    async with Tx():
        x = DB["users"].get(uid)
        if not x or x["tenant"] != uid or x["role"] != "admin": raise HTTPException(404, "Not found")
        x["image_limit"] = lim; await save()   # lowering it below the photos already in use keeps them, but allows no new ones
    return {"image_limit": lim, "images_used": img_used(uid)}


@app.post("/api/accounts/{uid}/topup")
async def topup(uid: str, b: dict, u=Depends(sup)):
    n = int(num(b.get("units")))
    async with Tx():
        x = DB["users"].get(uid)
        if not x or x["tenant"] != uid or n <= 0: raise HTTPException(400, "Invalid top-up")
        x["wallet"] += n; await save()
    return {"wallet": x["wallet"]}


@app.get("/")
def index(): return FileResponse("static/index.html")


@app.get("/sw.js", include_in_schema=False)
def service_worker():   # served from the root so it can keep the whole app available offline
    return FileResponse("static/sw.js", media_type="application/javascript", headers={"Cache-Control": "no-cache", "Service-Worker-Allowed": "/"})


@app.get("/favicon.ico", include_in_schema=False)
def favicon(): return FileResponse("static/favicon.ico")
app.mount("/static", StaticFiles(directory="static"), name="static")
