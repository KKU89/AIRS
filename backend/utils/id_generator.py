import uuid
from utils.time_utils import utc_now


def generate_uid(prefix: str) -> str:
    stamp = utc_now().strftime("%Y%m%d")
    short_hex = uuid.uuid4().hex[:6].upper()
    return f"{prefix}-{stamp}-{short_hex}"
