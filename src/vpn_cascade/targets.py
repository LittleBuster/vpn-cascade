"""Shared, explicit selection of server roles for changes and removal."""
from .errors import SetupError


def selected_roles(target="all"):
    """Return a fixed ordered scope; invalid input must never broaden it."""
    if not isinstance(target, str) or target not in ("arm", "ru", "all"):
        raise SetupError("Выберите зарубежный, российский или все серверы.")
    return ("ru", "arm") if target == "all" else (target,)
