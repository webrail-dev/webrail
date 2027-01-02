"""webrail for Python: a thin helper around the local webrail server (Node.js 20 or newer)."""

from .browser_use import browser_use_tools, without_sign_ins
from .client import Webrail, WebrailError

__all__ = ["Webrail", "WebrailError", "browser_use_tools", "without_sign_ins"]
__version__ = "0.1.2"
