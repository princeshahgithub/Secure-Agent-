import hmac, hashlib, json, base64, time, os

_KEY = os.urandom(32)

class TokenError(Exception): pass

def _b(x): return base64.urlsafe_b64encode(x).decode().rstrip("=")
def _ub(s): return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

def issue(user_id, tenant, role, scopes, ttl=300, now=None):
    claims = {"sub": user_id, "tenant": tenant, "role": role, "scopes": sorted(scopes),
              "exp": (now or time.time()) + ttl}
    body = _b(json.dumps(claims).encode())
    sig = _b(hmac.new(_KEY, body.encode(), hashlib.sha256).digest())
    return f"{body}.{sig}"

def verify(token, scope=None, now=None):
    try:
        body, sig = token.split(".")
    except ValueError:
        raise TokenError("malformed token")
    good = _b(hmac.new(_KEY, body.encode(), hashlib.sha256).digest())
    if not hmac.compare_digest(sig, good): raise TokenError("bad signature")
    claims = json.loads(_ub(body))
    if (now or time.time()) > claims["exp"]: raise TokenError("token expired")
    if scope and scope not in claims["scopes"]: raise TokenError(f"missing scope {scope}")
    return claims
