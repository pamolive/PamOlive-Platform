"""Fail-closed PostgreSQL connection contract for database-partitioned HA nodes.

An unreachable node can leave a transaction idle on PostgreSQL after the
client loses its route. Its row locks must expire on the *server*, without
depending on the disconnected client to roll back.
"""

import re
from urllib.parse import parse_qsl, urlsplit


def idle_transaction_timeout_ms(environment):
    mode = environment.get("PAMOLIVE_HA_MODE")
    qualification = environment.get("PAMOLIVE_HA_QUALIFICATION")
    raw = environment.get("PAMOLIVE_HA_DB_IDLE_TIMEOUT_MS")
    if mode not in (None, "0", "1") or qualification not in (None, "0", "1"):
        raise ValueError("Invalid HA mode or qualification flag.")
    # The qualification flag also covers P0 trust ceremonies that do not test
    # a database partition. The explicit HA mode selects this connection GUC.
    enabled = mode == "1"
    if not enabled:
        if raw is not None:
            raise ValueError("HA database timeout requires HA mode.")
        return None
    url = urlsplit(environment.get("DATABASE_URL", ""))
    if url.scheme not in ("postgres", "postgresql"):
        raise ValueError("HA mode requires PostgreSQL.")
    if raw is None or not re.fullmatch(r"[1-9][0-9]{3}", raw):
        raise ValueError("HA database idle transaction timeout is required.")
    value = int(raw)
    if not 1000 <= value <= 5000:
        raise ValueError("HA database idle transaction timeout must be 1000–5000 ms.")
    if environment.get("PGOPTIONS"):
        raise ValueError("HA mode forbids PGOPTIONS overrides.")
    if any(key.lower() == "options" for key, _ in parse_qsl(url.query, keep_blank_values=True)):
        raise ValueError("HA mode forbids DATABASE_URL options overrides.")
    return value
