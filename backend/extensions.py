
from flask import request
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address


def login_rate_limit_key():
    data = request.get_json(silent=True) or {}
    email = data.get("email", "")

    if isinstance(email, str) and email.strip():
        return "login-email:" + email.strip().lower()

    return get_remote_address()


limiter = Limiter(
    key_func=get_remote_address,
    default_limits=[],
    storage_uri="memory://"
)
