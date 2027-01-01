from slowapi import Limiter
from slowapi.util import get_remote_address

# NOTE: slowapi's default in-memory storage is process-local.
# Before deploying multiple application workers or replicas, configure a shared
# distributed storage backend (e.g., Redis) via storage_uri.
limiter = Limiter(key_func=get_remote_address)
