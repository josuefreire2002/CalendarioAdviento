from collections import deque
from hashlib import scrypt
from hmac import compare_digest
from secrets import token_urlsafe
from threading import Lock
from time import monotonic


USERNAME = "elisa.rubio"
SESSION_SECONDS = 8 * 60 * 60
RATE_WINDOW = 60
RATE_LIMIT = 6
ACCOUNT_SALT = bytes.fromhex("2c35a2c75fde01b996839af4942d57ca")
ACCOUNT_VERIFIER = bytes.fromhex("7cf05c6a894f4752c91db62d22bdec1ad461acb2a1d36d4640a0a7b9a146dfab")


class TooManyAttempts(Exception):
    pass


class CalendarAccess:
    def __init__(self):
        self.sessions = {}
        self.attempts = deque()
        self.lock = Lock()

    def is_active(self, token):
        with self.lock:
            return self.sessions.get(token, 0) > monotonic()

    def sign_in(self, username, selected):
        now = monotonic()
        with self.lock:
            while self.attempts and self.attempts[0] <= now - RATE_WINDOW:
                self.attempts.popleft()
            if len(self.attempts) >= RATE_LIMIT:
                raise TooManyAttempts
            self.attempts.append(now)

        digest = scrypt(selected.encode("ascii"), salt=ACCOUNT_SALT,
                        n=2**16, r=8, p=1, maxmem=72 * 1024 * 1024, dklen=32)
        date_valid = compare_digest(digest, ACCOUNT_VERIFIER)
        user_valid = compare_digest(username.encode("utf-8"), USERNAME.encode("utf-8"))
        if not (date_valid and user_valid):
            return None

        token = token_urlsafe(32)
        now = monotonic()
        with self.lock:
            self.attempts.clear()
            self.sessions = {key: limit for key, limit in self.sessions.items() if limit > now}
            if len(self.sessions) >= 32:
                del self.sessions[next(iter(self.sessions))]
            self.sessions[token] = now + SESSION_SECONDS
        return token

    def sign_out(self, token):
        with self.lock:
            self.sessions.pop(token, None)
