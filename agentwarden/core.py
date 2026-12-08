"""Agent identities, role policies, signed tokens and authorization decisions."""

from __future__ import annotations

import base64
import fnmatch
import hashlib
import hmac
import json
import math
import os
import secrets
import time
from dataclasses import asdict, dataclass, field

__all__ = ["Rule", "Role", "Agent", "Directory", "TokenError"]


MAX_TTL = 86_400  # one day; long-lived bearer tokens outlive the policy decisions they encode


class TokenError(Exception):
    pass


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def sign_hs256(key: bytes, signing_input: bytes) -> str:
    """The JWS HS256 signature of RFC 7515: base64url(HMAC-SHA256(key, header.payload))."""
    return _b64(hmac.new(key, signing_input, hashlib.sha256).digest())


def key_id(key: bytes) -> str:
    """A public name for a key (the JWT 'kid' header), so verifiers know which key signed a token."""
    return hashlib.sha256(b"agentwarden-kid:" + key).hexdigest()[:16]


@dataclass
class Rule:
    """`effect` is allow/deny; `scope` is `action:resource-glob`; optional `max_amount` for spend scopes."""

    effect: str
    scope: str
    max_amount: float | None = None

    def matches(self, action: str, resource: str) -> bool:
        act, _, res = self.scope.partition(":")
        return fnmatch.fnmatchcase(action, act) and fnmatch.fnmatchcase(resource, res or "*")


@dataclass
class Role:
    name: str
    rules: list[Rule] = field(default_factory=list)


@dataclass
class Agent:
    agent_id: str
    owner: str
    roles: list[str]
    description: str = ""
    disabled: bool = False
    created_at: float = field(default_factory=time.time)


class Directory:
    def __init__(self, path: str | None = None, secret: str | None = None):
        self.path = path
        self.secret = (secret or os.environ.get("AGENTWARDEN_SECRET") or self._local_secret()).encode()
        # keys being rotated out still verify the tokens they signed until those tokens expire
        old = os.environ.get("AGENTWARDEN_OLD_SECRETS", "") if not secret else ""
        self.old_keys = [k.strip().encode() for k in old.split(",") if k.strip()]
        if path and not secret and not os.environ.get("AGENTWARDEN_SECRET"):
            self.old_keys += [k.encode() for k, _ in self._old_local()]
        self.roles: dict[str, Role] = {}
        self.agents: dict[str, Agent] = {}
        self.revoked: set[str] = set()
        self.audit_path = (path + ".audit.jsonl") if path else None
        self.audit: list[dict] = []
        if path and os.path.exists(path):
            self._load()

    def _local_secret(self) -> str:
        """No configured secret: never fall back to a guessable constant.

        With a store, mint a random secret once and keep it beside the store (owner-only where the OS allows);
        without one, use a per-process secret so tokens die with the process.
        """
        if not self.path:
            return secrets.token_hex(32)
        key_path = self.path + ".secret"
        if os.path.exists(key_path):
            with open(key_path, encoding="utf-8") as fh:
                return fh.read().strip()
        key = secrets.token_hex(32)
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(key)
        return key

    def _old_local(self) -> list[tuple[str, float]]:
        """(key, retired_at) pairs kept beside the store after a rotation."""
        path = (self.path or "") + ".secret.old"
        if not self.path or not os.path.exists(path):
            return []
        out = []
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                key, _, at = line.strip().partition(" ")
                if key:
                    out.append((key, float(at or 0)))
        return out

    def _write_private(self, path: str, text: str):
        tmp = path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp, path)

    def rotate_key(self, now: float | None = None) -> str:
        """New signing key for the store; the old one keeps verifying its tokens until they expire (MAX_TTL)."""
        if not self.path or os.environ.get("AGENTWARDEN_SECRET"):
            raise TokenError(
                "the key comes from AGENTWARDEN_SECRET: set a new one there and put the old one in "
                "AGENTWARDEN_OLD_SECRETS until its tokens have expired"
            )
        now = time.time() if now is None else now
        old = [*self._old_local(), (self.secret.decode(), now)]
        self._write_private(self.path + ".secret.old", "".join(f"{k} {at:.0f}\n" for k, at in old))
        new = secrets.token_hex(32)
        self._write_private(self.path + ".secret", new)
        self.old_keys = [self.secret, *self.old_keys]
        self.secret = new.encode()
        return key_id(self.secret)

    def retire_keys(self, now: float | None = None) -> int:
        """Forget rotated-out keys whose tokens can no longer be valid. Returns how many were removed."""
        now = time.time() if now is None else now
        old = self._old_local()
        keep = [(k, at) for k, at in old if now - at < MAX_TTL]
        if self.path:
            self._write_private(self.path + ".secret.old", "".join(f"{k} {at:.0f}\n" for k, at in keep))
        self.old_keys = [k.encode() for k, _ in keep]
        return len(old) - len(keep)

    # persistence -------------------------------------------------------
    def _load(self):
        with open(self.path, encoding="utf-8-sig") as fh:
            d = json.load(fh)
        if not isinstance(d, dict):
            raise ValueError(f"{self.path}: expected a JSON object with roles/agents/revoked")
        self.roles = {n: Role(n, [Rule(**r) for r in rules]) for n, rules in d.get("roles", {}).items()}
        self.agents = {a["agent_id"]: Agent(**a) for a in d.get("agents", [])}
        self.revoked = set(d.get("revoked", []))

    def save(self):
        if not self.path:
            return
        d = {
            "roles": {n: [asdict(r) for r in role.rules] for n, role in self.roles.items()},
            "agents": [asdict(a) for a in self.agents.values()],
            "revoked": sorted(self.revoked),
        }
        with open(self.path, "w", encoding="utf-8") as fh:
            json.dump(d, fh, indent=2)

    # admin -------------------------------------------------------------
    def add_role(self, name: str, allow=(), deny=(), spend_limits: dict | None = None) -> Role:
        spend_limits = spend_limits or {}
        for scope, limit in spend_limits.items():
            if not (isinstance(limit, (int, float)) and math.isfinite(limit) and limit >= 0):
                raise ValueError(f"spend limit for {scope} must be a finite number >= 0, got {limit!r}")
        rules = [Rule("allow", s, spend_limits.get(s)) for s in allow] + [Rule("deny", s) for s in deny]
        self.roles[name] = Role(name, rules)
        return self.roles[name]

    def add_agent(self, agent_id: str, owner: str, roles: list[str], description: str = "") -> Agent:
        missing = [r for r in roles if r not in self.roles]
        if missing:
            raise KeyError(f"unknown roles: {missing}")
        self.agents[agent_id] = Agent(agent_id, owner, list(roles), description)
        return self.agents[agent_id]

    def disable_agent(self, agent_id: str):
        self.agents[agent_id].disabled = True

    # tokens ------------------------------------------------------------
    def issue_token(self, agent_id: str, ttl: int = 900, now: float | None = None) -> str:
        agent = self.agents[agent_id]
        if agent.disabled:
            raise TokenError("agent disabled")
        if not 1 <= ttl <= MAX_TTL:
            raise TokenError(f"ttl must be between 1 and {MAX_TTL} seconds")
        now = time.time() if now is None else now
        claims = {
            "sub": agent_id,
            "roles": agent.roles,
            "iat": int(now),
            "exp": int(now + ttl),
            "jti": secrets.token_hex(8),
            "iss": "agentwarden",
        }
        head = {"alg": "HS256", "typ": "JWT", "kid": key_id(self.secret)}
        header = _b64(json.dumps(head, separators=(",", ":")).encode())
        body = _b64(json.dumps(claims, separators=(",", ":")).encode())
        return f"{header}.{body}.{sign_hs256(self.secret, f'{header}.{body}'.encode())}"

    def _claims(self, token: str) -> dict:
        """Signature-checked claims; raises TokenError for anything this directory did not sign."""
        try:
            header, body, sig = token.split(".")
        except ValueError:
            raise TokenError("malformed token") from None
        try:
            head = json.loads(_unb64(header))
        except (ValueError, TypeError):
            raise TokenError("malformed token") from None
        # the algorithm is fixed, never taken from the token: 'none' or RS256 headers are refused
        if not isinstance(head, dict) or head.get("alg") != "HS256":
            raise TokenError("unsupported algorithm")
        keys = [self.secret, *self.old_keys]
        if head.get("kid"):
            keys = [k for k in keys if key_id(k) == head["kid"]]
        signing_input = f"{header}.{body}".encode()
        if not any(hmac.compare_digest(sig, sign_hs256(k, signing_input)) for k in keys):
            raise TokenError("bad signature")
        try:
            claims = json.loads(_unb64(body))
            claims["exp"], claims["jti"], claims["sub"], claims["roles"]
        except (ValueError, TypeError, KeyError):
            raise TokenError("malformed token") from None
        return claims

    def verify_token(self, token: str, now: float | None = None) -> dict:
        claims = self._claims(token)
        if (time.time() if now is None else now) >= claims["exp"]:
            raise TokenError("token expired")
        if claims["jti"] in self.revoked:
            raise TokenError("token revoked")
        agent = self.agents.get(claims["sub"])
        if not agent or agent.disabled:
            raise TokenError("agent unknown or disabled")
        return claims

    def revoke(self, token: str):
        """Only a token this directory signed can be revoked, so junk cannot fill the revocation list."""
        self.revoked.add(self._claims(token)["jti"])

    # authorization -----------------------------------------------------
    def authorize(
        self, token: str, action: str, resource: str, amount: float | None = None, now: float | None = None
    ) -> tuple[bool, str]:
        try:
            claims = self.verify_token(token, now)
        except TokenError as e:
            return self._log(None, action, resource, False, str(e))
        if amount is not None and not (math.isfinite(amount) and amount >= 0):
            return self._log(claims["sub"], action, resource, False, f"invalid amount {amount!r}")
        # the agent's *current* roles decide; the token's role list only narrows them, so a downgrade
        # takes effect immediately instead of when the token expires
        current = self.agents[claims["sub"]].roles
        active = [name for name in current if name in claims["roles"]]
        rules = [r for name in active if name in self.roles for r in self.roles[name].rules]
        for r in rules:
            if r.effect == "deny" and r.matches(action, resource):
                return self._log(claims["sub"], action, resource, False, f"explicit deny {r.scope}")
        for r in rules:
            if r.effect == "allow" and r.matches(action, resource):
                if r.max_amount is not None and (amount is None or amount > r.max_amount):
                    return self._log(claims["sub"], action, resource, False, f"amount exceeds limit {r.max_amount}")
                return self._log(claims["sub"], action, resource, True, f"allowed by {r.scope}")
        return self._log(claims["sub"], action, resource, False, "no matching grant")

    def _log(self, agent, action, resource, allowed, reason):
        entry = {
            "ts": time.time(),
            "agent": agent,
            "action": action,
            "resource": resource,
            "allowed": allowed,
            "reason": reason,
        }
        self.audit.append(entry)
        if self.audit_path:
            with open(self.audit_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry) + "\n")
        return allowed, reason
