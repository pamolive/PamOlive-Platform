"""Disposable two-group SCIM target for the browser mobility journey.

The existing synthetic user belongs to neither group at startup. The product
must add the old group, confirm its removal, and only then add the new group.
Only fixed route metadata and changed group effects are retained; credentials
and request bodies are never logged. This is not a real identity authority.
"""

import hmac
import json
import re

from platform_modules.connectors.scim import PATCH_SCHEMA

from .scim_browser_peer import (
    BASE_PATH,
    MAX_BODY,
    MAX_PATH,
    MAX_REQUESTS,
    USER_ID,
    SyntheticScimPeer,
    _unique_object,
)

OLD_GROUP_ID = "group-old"
NEW_GROUP_ID = "group-new"
_GROUPS = frozenset((OLD_GROUP_ID, NEW_GROUP_ID))
_GROUP_PATHS = {group: BASE_PATH + "/Groups/" + group for group in _GROUPS}
_GET_PATHS = frozenset(
    (
        BASE_PATH + "/ServiceProviderConfig",
        BASE_PATH + "/Users?count=1",
        BASE_PATH + "/Users/" + USER_ID,
        *(_GROUP_PATHS[group] + "?attributes=id,members" for group in _GROUPS),
    )
)
_PATCH_PATHS = frozenset(_GROUP_PATHS.values())


def _reject_constant(_value):
    raise ValueError("nonfinite_scim_json")


class SyntheticScimMoverPeer(SyntheticScimPeer):
    """Use ``with SyntheticScimMoverPeer() as peer`` on isolated Linux."""

    def __init__(self):
        super().__init__()
        self._group_members = {group: set() for group in _GROUPS}
        self._effect_events = []
        self._post_attempts = 0

    def members(self, group_id=OLD_GROUP_ID):
        if group_id not in _GROUPS:
            raise ValueError("synthetic_scim_unknown_group")
        with self._lock:
            return frozenset(self._group_members[group_id])

    def effect_events(self):
        """Ordered (sequence, add/remove, fixed group ID) for changed effects."""
        with self._lock:
            return tuple(self._effect_events)

    def post_attempt_count(self):
        """Count every HTTP POST, including rejected requests."""
        with self._lock:
            return self._post_attempts

    def _handler(self):
        parent = super()._handler()
        peer = self

        class Handler(parent):
            def _authorize(self, method):
                if len(self.path) > MAX_PATH or "#" in self.path:
                    self._answer(404)
                    return False
                headers = self.headers.get_all("Authorization", [])
                if len(headers) != 1 or not hmac.compare_digest(headers[0], "Bearer " + peer.token):
                    self._answer(401)
                    return False
                allowed = _GET_PATHS if method == "GET" else _PATCH_PATHS
                if self.path not in allowed:
                    self._answer(404)
                    return False
                with peer._lock:
                    accepted = peer._request_count < MAX_REQUESTS
                    if accepted:
                        peer._request_count += 1
                if not accepted:
                    self._answer(429)
                    return False
                return True

            def do_GET(self):
                if not self._authorize("GET"):
                    return
                if self.headers.get("Content-Length") or self.headers.get("Transfer-Encoding"):
                    self._answer(400)
                    self._record("GET", 400)
                    return
                with peer._lock:
                    if self.path.endswith("/ServiceProviderConfig"):
                        value = {"patch": {"supported": True}}
                    elif self.path == BASE_PATH + "/Users?count=1":
                        value = {"Resources": [{"id": USER_ID, "active": peer._active}]}
                    elif self.path == BASE_PATH + "/Users/" + USER_ID:
                        value = {"id": USER_ID, "active": peer._active}
                    else:
                        group = self.path.removeprefix(BASE_PATH + "/Groups/").split("?", 1)[0]
                        value = {
                            "id": group,
                            "members": [
                                {"value": member} for member in sorted(peer._group_members[group])
                            ],
                        }
                self._answer(200, value)
                self._record("GET", 200)

            def do_PATCH(self):
                if not self._authorize("PATCH"):
                    return
                lengths = self.headers.get_all("Content-Length", [])
                if (
                    len(lengths) != 1
                    or re.fullmatch(r"[1-9][0-9]{0,3}", lengths[0]) is None
                    or not 1 <= int(lengths[0]) <= MAX_BODY
                    or self.headers.get("Transfer-Encoding")
                ):
                    self._answer(413)
                    self._record("PATCH", 413)
                    return
                if self.headers.get("Content-Type") != "application/scim+json":
                    self._answer(415)
                    self._record("PATCH", 415)
                    return
                body = self.rfile.read(int(lengths[0]))
                if len(body) != int(lengths[0]):
                    self._answer(400)
                    self._record("PATCH", 400)
                    return
                try:
                    payload = json.loads(
                        body,
                        object_pairs_hook=_unique_object,
                        parse_constant=_reject_constant,
                    )
                    if not isinstance(payload, dict) or set(payload) != {
                        "schemas",
                        "Operations",
                    }:
                        raise ValueError
                    if payload["schemas"] != [PATCH_SCHEMA]:
                        raise ValueError
                    operations = payload["Operations"]
                    if not isinstance(operations, list) or len(operations) != 1:
                        raise ValueError
                    operation = operations[0]
                    if operation == {
                        "op": "add",
                        "path": "members",
                        "value": [{"value": USER_ID}],
                    }:
                        present = True
                    elif operation == {
                        "op": "remove",
                        "path": f'members[value eq "{USER_ID}"]',
                    }:
                        present = False
                    else:
                        raise ValueError
                except (ValueError, TypeError, UnicodeError):
                    self._answer(400)
                    self._record("PATCH", 400)
                    return
                group = self.path.removeprefix(BASE_PATH + "/Groups/")
                with peer._lock:
                    if not peer._ignore_patch:
                        before = USER_ID in peer._group_members[group]
                        if present:
                            peer._group_members[group].add(USER_ID)
                        else:
                            peer._group_members[group].discard(USER_ID)
                        if before != present:
                            peer._effects += 1
                            peer._effect_events.append(
                                (
                                    len(peer._effect_events) + 1,
                                    "add" if present else "remove",
                                    group,
                                )
                            )
                self._answer(204)
                self._record("PATCH", 204)

            def do_POST(self):
                with peer._lock:
                    peer._post_attempts += 1
                    peer._requests.append(("POST", "<rejected>", 405))
                self._answer(405)

        return Handler
