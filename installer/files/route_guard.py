"""Reject concurrent commands and commands based on a stale panel snapshot."""

import secrets
import threading


class RouteGuard:
    def __init__(self, error):
        self.error = error
        self.lock = threading.Lock()
        self.revision = secrets.token_hex(16)

    def status(self, collect):
        revision = self.revision
        if self.lock.locked():
            return {"switching": True}
        status = collect()
        if self.lock.locked() or self.revision != revision:
            return {"switching": True}
        return dict(status, switching=False, revision=revision)

    def change(self, expected, operation, *args):
        if not self.lock.acquire(blocking=False):
            raise self.error(409, "Уже идёт переключение. Дождитесь завершения.")
        try:
            if not expected or expected != self.revision:
                raise self.error(409, "Состояние изменилось. Проверьте активный клиент и повторите действие.")
            # Even a failed switch can change the route while rolling back.
            self.revision = secrets.token_hex(16)
            return operation(*args)
        finally:
            self.lock.release()
