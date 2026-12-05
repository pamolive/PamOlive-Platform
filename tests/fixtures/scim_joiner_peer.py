"""One disposable SCIM joiner, built on the bounded loopback TLS fixture.

This peer deliberately supports one synthetic created user and one group. It
never creates a portal identity or treats a matching name as ownership proof.
Only fixed, redacted request metadata is retained; the bearer token stays in
the fixture owner and the server-side connector setup.
"""

import hmac
import json
import re
import socket
import uuid
from urllib.parse import parse_qs, quote, urlsplit

from platform_modules.connectors.scim import PATCH_SCHEMA, USER_SCHEMA

from .scim_browser_peer import (
    BASE_PATH,
    GROUP_ID,
    MAX_BODY,
    MAX_PATH,
    MAX_REQUESTS,
    SyntheticScimPeer,
    _unique_object,
)

CREATED_ID = "created-1"
PREEXISTING_ID = "preexisting-1"
_USERS = BASE_PATH + "/Users"
_GROUP = BASE_PATH + "/Groups/" + GROUP_ID
_FILTER_PREFIX = _USERS + "?filter="
_USERNAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@-]{0,179}\Z")


def _external_id(value):
    if not isinstance(value, str):
        return False
    parts = value.split(":")
    if len(parts) != 4 or parts[0] != "pamolive":
        return False
    try:
        return all(str(uuid.UUID(item)) == item for item in parts[1:])
    except ValueError:
        return False


def _filter(path):
    parsed = urlsplit(path)
    if parsed.path != _USERS or not parsed.query.startswith("filter="):
        return None
    try:
        params = parse_qs(parsed.query, strict_parsing=True)
        if set(params) != {"filter", "count"} or params["count"] != ["2"]:
            return None
        expressions = params["filter"]
        if len(expressions) != 1:
            return None
        attribute, marker, encoded = expressions[0].partition(" eq ")
        value = json.loads(encoded, object_pairs_hook=_unique_object)
        if (
            marker != " eq "
            or attribute not in ("userName", "externalId")
            or not isinstance(value, str)
            or not 1 <= len(value) <= 180
            or any(ord(char) < 33 for char in value)
            or parsed.query != "filter=" + quote(expressions[0], safe="") + "&count=2"
        ):
            return None
        return attribute, value
    except (ValueError, UnicodeError):
        return None


def _reject_constant(_value):
    raise ValueError("nonfinite_scim_json")


class SyntheticScimJoinerPeer(SyntheticScimPeer):
    """Use ``with SyntheticScimJoinerPeer() as peer`` on isolated Linux."""

    def __init__(self):
        super().__init__()
        self._users = {}
        self._post_count = 0
        self._post_attempts = 0
        self._lose_post_response = False

    def created_user(self):
        with self._lock:
            row = self._users.get(CREATED_ID)
            return dict(row) if row is not None else None

    def post_count(self):
        with self._lock:
            return self._post_count

    def post_attempt_count(self):
        """All parsed HTTP POSTs, including unauthorized and malformed requests."""
        with self._lock:
            return self._post_attempts

    def user_active(self):
        with self._lock:
            row = self._users.get(CREATED_ID)
            return row["active"] if row is not None else None

    def lose_post_response(self, enabled):
        if type(enabled) is not bool:
            raise ValueError("synthetic_scim_lose_response_boolean_required")
        with self._lock:
            self._lose_post_response = enabled

    def seed_preexisting(self, username, external_id="unrelated-external-id"):
        """Set up an unrelated homonym; the product must never adopt it."""
        if not isinstance(username, str) or _USERNAME.fullmatch(username) is None:
            raise ValueError("synthetic_scim_preexisting_username_invalid")
        if not isinstance(external_id, str) or not 1 <= len(external_id) <= 180:
            raise ValueError("synthetic_scim_preexisting_external_id_invalid")
        with self._lock:
            if self._users or self._post_count:
                raise ValueError("synthetic_scim_preexisting_must_be_seeded_first")
            self._users[PREEXISTING_ID] = dict(
                id=PREEXISTING_ID,
                userName=username,
                externalId=external_id,
                active=True,
            )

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
                permitted = (
                    (
                        method == "GET"
                        and (
                            self.path
                            in (
                                BASE_PATH + "/ServiceProviderConfig",
                                _USERS + "?count=1",
                                _GROUP + "?attributes=id,members",
                                _USERS + "/" + CREATED_ID,
                                _USERS + "/" + PREEXISTING_ID,
                            )
                            or _filter(self.path) is not None
                        )
                    )
                    or (method == "POST" and self.path == _USERS)
                    or (method == "PATCH" and self.path in (_GROUP, _USERS + "/" + CREATED_ID))
                )
                if not permitted:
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

            def _record(self, method, status):
                # Filter values include synthetic organization/account UUIDs;
                # retain only the route shape in diagnostic metadata.
                route = _USERS + "?filter=<redacted>&count=2" if _filter(self.path) else self.path
                with peer._lock:
                    peer._requests.append((method, route, status))

            def _payload(self):
                lengths = self.headers.get_all("Content-Length", [])
                if (
                    len(lengths) != 1
                    or re.fullmatch(r"[1-9][0-9]{0,3}", lengths[0]) is None
                    or not 1 <= int(lengths[0]) <= MAX_BODY
                    or self.headers.get("Transfer-Encoding")
                ):
                    self._answer(413)
                    self._payload_status = 413
                    return None
                if self.headers.get("Content-Type") != "application/scim+json":
                    self._answer(415)
                    self._payload_status = 415
                    return None
                raw = self.rfile.read(int(lengths[0]))
                if len(raw) != int(lengths[0]):
                    self._answer(400)
                    self._payload_status = 400
                    return None
                try:
                    value = json.loads(
                        raw,
                        object_pairs_hook=_unique_object,
                        parse_constant=_reject_constant,
                    )
                    if not isinstance(value, dict):
                        raise ValueError
                    return value
                except (ValueError, UnicodeError):
                    self._answer(400)
                    self._payload_status = 400
                    return None

            def do_GET(self):
                if not self._authorize("GET"):
                    return
                if self.headers.get("Content-Length") or self.headers.get("Transfer-Encoding"):
                    self._answer(400)
                    self._record("GET", 400)
                    return
                if self.path.endswith("/ServiceProviderConfig"):
                    value = {"patch": {"supported": True}, "filter": {"supported": True}}
                elif self.path == _USERS + "?count=1":
                    with peer._lock:
                        users = [dict(row) for row in peer._users.values()]
                    value = {"Resources": users[:1], "totalResults": len(users)}
                elif selected := _filter(self.path):
                    attribute, wanted = selected
                    with peer._lock:
                        users = [
                            dict(row)
                            for row in peer._users.values()
                            if row.get(attribute) == wanted
                            or attribute == "userName"
                            and row["userName"].casefold() == wanted.casefold()
                        ]
                    value = {"Resources": users[:2], "totalResults": len(users)}
                elif self.path == _GROUP + "?attributes=id,members":
                    with peer._lock:
                        members = tuple(sorted(peer._members))
                    value = {"id": GROUP_ID, "members": [{"value": item} for item in members]}
                else:
                    identifier = self.path.rsplit("/", 1)[1]
                    with peer._lock:
                        user = peer._users.get(identifier)
                        value = dict(user) if user is not None else None
                    if value is None:
                        self._answer(404)
                        self._record("GET", 404)
                        return
                self._answer(200, value)
                self._record("GET", 200)

            def do_POST(self):
                with peer._lock:
                    peer._post_attempts += 1
                if not self._authorize("POST"):
                    return
                payload = self._payload()
                if payload is None:
                    self._record("POST", self._payload_status)
                    return
                username = payload.get("userName")
                external_id = payload.get("externalId")
                if (
                    set(payload) != {"schemas", "userName", "externalId", "active"}
                    or payload["schemas"] != [USER_SCHEMA]
                    or not isinstance(username, str)
                    or _USERNAME.fullmatch(username) is None
                    or not _external_id(external_id)
                    or payload["active"] is not False
                ):
                    self._answer(400)
                    self._record("POST", 400)
                    return
                with peer._lock:
                    peer._post_count += 1
                    collision = bool(
                        CREATED_ID in peer._users
                        or any(
                            row["userName"].casefold() == username.casefold()
                            or row["externalId"] == external_id
                            for row in peer._users.values()
                        )
                    )
                    if not collision:
                        row = dict(
                            id=CREATED_ID,
                            userName=username,
                            externalId=external_id,
                            active=False,
                        )
                        peer._users[CREATED_ID] = row
                        peer._effects += 1
                        lose_response = peer._lose_post_response
                        peer._lose_post_response = False
                if collision:
                    self._answer(409)
                    self._record("POST", 409)
                elif lose_response:
                    self._record("POST", "response_lost")
                    self.close_connection = True
                    try:
                        self.connection.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                    self.connection.close()
                else:
                    self._answer(201, row)
                    self._record("POST", 201)

            def do_PATCH(self):
                if not self._authorize("PATCH"):
                    return
                payload = self._payload()
                if payload is None:
                    self._record("PATCH", self._payload_status)
                    return
                if set(payload) != {"schemas", "Operations"} or payload["schemas"] != [
                    PATCH_SCHEMA
                ]:
                    self._answer(400)
                    self._record("PATCH", 400)
                    return
                operations = payload["Operations"]
                if not isinstance(operations, list) or len(operations) != 1:
                    self._answer(400)
                    self._record("PATCH", 400)
                    return
                operation = operations[0]
                if not isinstance(operation, dict):
                    self._answer(400)
                    self._record("PATCH", 400)
                    return
                with peer._lock:
                    if CREATED_ID not in peer._users:
                        status = 404
                    elif self.path == _GROUP:
                        if operation == {
                            "op": "add",
                            "path": "members",
                            "value": [{"value": CREATED_ID}],
                        }:
                            present = True
                        elif operation == {
                            "op": "remove",
                            "path": 'members[value eq "created-1"]',
                        }:
                            present = False
                        else:
                            present = None
                        if present is None:
                            status = 400
                        else:
                            status = 204
                            if not peer._ignore_patch:
                                before = CREATED_ID in peer._members
                                if present:
                                    peer._members.add(CREATED_ID)
                                else:
                                    peer._members.discard(CREATED_ID)
                                peer._effects += before != present
                    elif operation in (
                        {"op": "replace", "path": "active", "value": True},
                        {"op": "replace", "path": "active", "value": False},
                    ):
                        status = 204
                        if not peer._ignore_patch:
                            active = operation["value"]
                            if peer._users[CREATED_ID]["active"] != active:
                                peer._users[CREATED_ID]["active"] = active
                                peer._effects += 1
                    else:
                        status = 400
                self._answer(status)
                self._record("PATCH", status)

        return Handler
