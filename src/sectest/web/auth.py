"""Dashboard sign-in: one account, a session cookie, and a first-run password change.

SECTEST_PASSWORD only gets past the sign-in page while no password is stored. Signing in with it gives
a session that may do nothing but choose a real password; after that only the stored one works.
Choosing a password ends every other session. Sessions live in memory, so restarting the dashboard
signs everyone out. Wrong passwords are limited per address and overall (Limiter): a sliding window,
so an address that hit the limit may try again as its oldest failures age out.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from dataclasses import dataclass

from ..store import Store, now

COOKIE = "sectest_session"
MIN_LENGTH = 10
MAX_LENGTH = 1024
IDLE = 12 * 3600          # a session unused this long ends
LIFETIME = 7 * 86400      # and none lasts longer than this
PER_ADDRESS = 5           # wrong passwords from one address ...
OVERALL = 20              # ... or from everyone together (there is one account) ...
WINDOW = 15 * 60          # ... within this many seconds refuse further tries
MAX_SESSIONS = 50
_N, _R, _P = 2 ** 14, 8, 1  # scrypt: about 16 MiB and 50 ms a check


def _b(s: str) -> bytes:
    return s.encode("utf-8", "surrogatepass")  # JSON can carry lone surrogates


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    key = hashlib.scrypt(_b(password), salt=salt, n=_N, r=_R, p=_P, dklen=32)
    return f"scrypt${_N}${_R}${_P}${salt.hex()}${key.hex()}"


def check_password(password: str, stored: str) -> bool:
    try:
        algo, n, r, p, salt, key = stored.split("$")
        if algo != "scrypt":
            return False
        got = hashlib.scrypt(_b(password), salt=bytes.fromhex(salt), n=int(n), r=int(r), p=int(p),
                             dklen=len(key) // 2)
    except ValueError:
        return False
    return hmac.compare_digest(got.hex(), key)


class Locked(Exception):
    """Too many wrong passwords; `wait` is the seconds until the next try is allowed."""

    def __init__(self, wait: float) -> None:
        super().__init__(wait)
        self.wait = wait


class Limiter:
    """Wrong passwords in a sliding window: per address, plus an overall cap so many addresses can't share
    the work of guessing. A right password clears that address's count. Not thread-safe: Auth locks it."""

    def __init__(self, clock, per_address: int = PER_ADDRESS, overall: int = OVERALL, window: float = WINDOW) -> None:
        self.clock, self.per_address, self.overall, self.window = clock, per_address, overall, window
        self._failures: dict[str, list[float]] = {}
        self._all: list[float] = []

    def _recent(self, times: list[float]) -> list[float]:
        since = self.clock() - self.window
        return [t for t in times if t > since]

    def wait_for(self, address: str) -> float:
        """Seconds until `address` may try again, or 0."""
        mine = self._recent(self._failures.get(address, []))
        if mine:
            self._failures[address] = mine
        else:
            self._failures.pop(address, None)
        self._all = self._recent(self._all)

        def until(times: list[float], limit: int) -> float:
            return times[-limit] + self.window - self.clock() if len(times) >= limit else 0.0
        return max(until(mine, self.per_address), until(self._all, self.overall), 0.0)

    def fail(self, address: str) -> None:
        t = self.clock()
        self._failures.setdefault(address, []).append(t)
        self._all.append(t)

    def succeed(self, address: str) -> None:
        self._failures.pop(address, None)


@dataclass
class Session:
    full: bool        # False: signed in with SECTEST_PASSWORD, may only choose a password
    created: float
    seen: float


class Auth:
    def __init__(self, store: Store, default_password: str | None, username: str = "admin", clock=time.monotonic) -> None:
        self.store, self.default_password, self.username, self.clock = store, default_password, username, clock
        self._hash: str | None = (store.get("auth") or {}).get("hash")
        self._sessions: dict[str, Session] = {}
        self._limiter = Limiter(clock)
        self._lock = threading.Lock()

    @property
    def enabled(self) -> bool:
        return bool(self.default_password or self._hash)

    @property
    def needs_setup(self) -> bool:
        return self._hash is None

    # ------------------------------------------------------------ sessions
    def session(self, token: str | None) -> Session | None:
        if not token:
            return None
        with self._lock:
            s = self._sessions.get(token)
            if not s:
                return None
            t = self.clock()
            if t - s.seen > IDLE or t - s.created > LIFETIME:
                del self._sessions[token]
                return None
            s.seen = t
            return s

    def _new_session(self, full: bool) -> str:
        token, t = secrets.token_urlsafe(32), self.clock()
        with self._lock:
            self._sessions = {k: s for k, s in self._sessions.items()
                              if t - s.seen <= IDLE and t - s.created <= LIFETIME}
            while len(self._sessions) >= MAX_SESSIONS:
                del self._sessions[min(self._sessions, key=lambda k: self._sessions[k].seen)]
            self._sessions[token] = Session(full, t, t)
        return token

    def logout(self, token: str | None) -> None:
        with self._lock:
            self._sessions.pop(token or "", None)

    # ------------------------------------------------------------ wrong-password limits
    def _check_limit(self, address: str) -> None:
        with self._lock:
            wait = self._limiter.wait_for(address)
        if wait > 0:
            raise Locked(wait)

    def _fail(self, address: str) -> None:
        with self._lock:
            self._limiter.fail(address)

    def _right_password(self, password: str) -> bool:
        if self._hash:
            return check_password(password, self._hash)
        return bool(self.default_password) and hmac.compare_digest(_b(password), _b(self.default_password))

    # ------------------------------------------------------------ actions
    def login(self, username: str, password: str, address: str) -> str | None:
        """A new session token, or None for a wrong username or password."""
        self._check_limit(address)
        right_user = hmac.compare_digest(_b(username), _b(self.username))
        if not (self._right_password(password) and right_user):
            self._fail(address)
            return None
        with self._lock:
            self._limiter.succeed(address)
        return self._new_session(full=not self.needs_setup)

    def change_password(self, current: str, new: str, address: str) -> str:
        """Stores the new password, ends every session, and returns a new full one for the caller."""
        self._check_limit(address)
        if not self._right_password(current):
            self._fail(address)
            raise ValueError("Current password is wrong.")
        if len(new) < MIN_LENGTH:
            raise ValueError(f"The new password must be at least {MIN_LENGTH} characters.")
        if len(new) > MAX_LENGTH:
            raise ValueError(f"The new password must be at most {MAX_LENGTH} characters.")
        if self.default_password and new == self.default_password:
            raise ValueError("The new password can't be SECTEST_PASSWORD.")
        if self.username.lower() in new.lower():
            raise ValueError("The new password can't contain the username.")
        self._hash = hash_password(new)
        self.store.put("auth", {"hash": self._hash, "changed": now()})
        with self._lock:
            self._sessions.clear()
        return self._new_session(full=True)
