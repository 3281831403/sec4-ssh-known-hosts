"""Known-host record parsing and connection verification.

The store is a sequence of records.  A record may be a mapping with the
fields host, port, type, key and an optional hash_type, or a single line of
text in the compact form used by the tests.
"""

from __future__ import annotations

import fnmatch
from collections.abc import Mapping

DEFAULT_PORT = 22

KNOWN_KEY_TYPES = frozenset(
    {
        "ssh-ed25519",
        "ssh-rsa",
        "ssh-dss",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
    }
)

KNOWN_HASH_TYPES = frozenset({"plain", "sha1", "sha256"})

_HOST_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyz"
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "0123456789._-*?"
)


def _is_port(value):
    """Return True for a usable TCP port number."""
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and 1 <= value <= 65535
    )


def _is_hashed_host(host):
    """Return True when a host field looks like a hashed known-host token."""
    if not isinstance(host, str):
        return False
    if not host.startswith("|"):
        return False
    return len(host.split("|")) >= 4


def _split_hostspec(spec):
    """Split a host field into host, port and hash type."""
    if not isinstance(spec, str) or not spec:
        raise ValueError("host field is required")

    hash_type = "plain"
    port = DEFAULT_PORT
    host = spec

    if spec.startswith("["):
        end = spec.find("]")
        if end <= 1:
            raise ValueError("invalid bracketed host")
        host = spec[1:end]
        rest = spec[end + 1 :]
        if rest:
            if not rest.startswith(":"):
                raise ValueError("invalid bracketed host")
            port_text = rest[1:]
            if not port_text.isdigit():
                raise ValueError("invalid port")
            port = int(port_text)
    elif spec.startswith("|"):
        host = spec
        if spec.startswith("|1|"):
            hash_type = "sha1"
        elif spec.startswith("|2|"):
            hash_type = "sha256"
        else:
            hash_type = "unknown"
    elif spec.count(":") == 1:
        candidate_host, candidate_port = spec.rsplit(":", 1)
        if candidate_port.isdigit():
            host = candidate_host
            port = int(candidate_port)

    if not host:
        raise ValueError("host field is required")
    if not _is_port(port):
        raise ValueError("invalid port")
    if hash_type == "plain":
        # Host names are compared case-insensitively; hashed tokens are not
        # touched because their base64 payload is case-sensitive.
        host = host.lower()
    return host, port, hash_type


def parse_entry(line):
    """Parse one record into a normalized mapping."""
    if not isinstance(line, str):
        raise TypeError("line must be a string")

    text = line.strip()
    if not text or text.startswith("#"):
        raise ValueError("empty or comment line")

    fields = text.split()
    if len(fields) == 3:
        hostspec, key_type, key = fields
        host, port, hash_type = _split_hostspec(hostspec)
    elif len(fields) == 4:
        hostspec, port_text, key_type, key = fields
        host, embedded_port, hash_type = _split_hostspec(hostspec)
        if not port_text.isdigit():
            raise ValueError("invalid port")
        port = int(port_text)
        if not _is_port(port):
            raise ValueError("invalid port")
        if embedded_port != DEFAULT_PORT and embedded_port != port:
            raise ValueError("conflicting ports")
    else:
        raise ValueError("record must have three or four fields")

    if not key:
        raise ValueError("key is required")
    return {
        "host": host,
        "port": port,
        "type": key_type.lower(),
        "key": key,
        "hash_type": hash_type,
    }


def check_host_format(host):
    """Return True when a host name has a supported shape."""
    if not isinstance(host, str):
        return False
    if not host or len(host) > 253:
        return False
    if host != host.strip():
        return False
    if host.startswith(".") or host.endswith(".") or ".." in host:
        return False
    if any(char not in _HOST_CHARS for char in host):
        return False
    for label in host.split("."):
        if not label or len(label) > 63:
            return False
    return True


def _wildcard_match(pattern, host):
    """Match a known-host wildcard pattern against one host."""
    if pattern.startswith("*"):
        suffix = pattern[1:].lstrip(".")
        return host.endswith(suffix)
    if pattern.endswith("*"):
        prefix = pattern[:-1].rstrip(".")
        return host.startswith(prefix)
    return fnmatch.fnmatchcase(host, pattern)


def _host_matches(entry, host):
    """Return True when the record host field matches a host name."""
    pattern = entry.get("host")
    if not isinstance(pattern, str) or not pattern:
        return False
    # Hashed hosts are opaque tokens and must be compared verbatim.
    if pattern.startswith("|"):
        return pattern == host
    pattern = pattern.lower()
    host = host.lower()
    if "*" in pattern or "?" in pattern:
        return _wildcard_match(pattern, host)
    return pattern == host


def match_entry(entry, host, port):
    """Return True when an entry names the same host and port."""
    if not isinstance(entry, Mapping):
        return False
    if not isinstance(host, str) or not _is_port(port):
        return False
    if not _host_matches(entry, host):
        return False
    # The port is part of the record identity: a record for one port must
    # never satisfy a connection on another port.
    return entry.get("port") == port


def check_key(entry, presented):
    """Return True when the presented key matches the stored key exactly."""
    if not isinstance(entry, Mapping):
        return False
    if not isinstance(presented, str):
        return False
    stored = entry.get("key")
    if not isinstance(stored, str):
        return False
    # Byte-exact comparison: equal length is not enough.
    return stored == presented


def _allowed_hash_types(policy):
    """Extract the allowed hash types from a policy value."""
    if policy is None:
        return None
    if isinstance(policy, str):
        value = policy.strip().lower()
        if value in ("", "any", "*"):
            return None
        return {value}
    if not isinstance(policy, Mapping):
        return None

    raw = policy.get("hash_types")
    if raw is None:
        raw = policy.get("hash_type")
    if raw is None:
        return None
    if isinstance(raw, str):
        raw = [raw]
    try:
        allowed = {str(item).strip().lower() for item in raw}
    except TypeError:
        # A malformed policy must not turn into a permissive one: deny every
        # hashed record until the caller supplies a usable allow-list.
        return frozenset()
    if not allowed or "any" in allowed or "*" in allowed:
        return None
    return allowed


def check_hash_type(entry, policy):
    """Return True when the record hash type is accepted by the policy."""
    if not isinstance(entry, Mapping):
        return False
    hash_type = entry.get("hash_type", "plain")
    if not isinstance(hash_type, str):
        return False
    hash_type = hash_type.strip().lower()
    if hash_type == "plain":
        # Plain records declare no hash type and are not policy-gated.
        return True
    if hash_type not in KNOWN_HASH_TYPES:
        # An unknown hash type must never pass silently.
        return False

    allowed = _allowed_hash_types(policy)
    if allowed is None:
        # No policy restriction configured.
        return True
    return hash_type in allowed


def _as_entry(raw):
    """Return a mapping copy of one store record."""
    if isinstance(raw, Mapping):
        return dict(raw)
    if isinstance(raw, str):
        return parse_entry(raw)
    raise TypeError("record must be a mapping or a string")


def validate_store(store):
    """Return the structural problems found in a host record store."""
    if not isinstance(store, (list, tuple)):
        return ["store must be a sequence"]

    issues = []
    seen = {}
    for index, raw in enumerate(store):
        try:
            entry = _as_entry(raw)
        except (TypeError, ValueError):
            issues.append("entry %d: cannot parse" % index)
            continue

        host = entry.get("host")
        hash_type = entry.get("hash_type", "plain")
        if not isinstance(hash_type, str):
            issues.append("entry %d: invalid hash type" % index)
            hash_type = "unknown"
        else:
            hash_type = hash_type.strip().lower()

        if not isinstance(host, str) or not host:
            issues.append("entry %d: missing host" % index)
        elif hash_type == "plain":
            if not check_host_format(host):
                issues.append("entry %d: invalid host" % index)
        elif not _is_hashed_host(host):
            issues.append("entry %d: invalid hashed host" % index)

        port = entry.get("port")
        port_ok = False
        if port is None:
            issues.append("entry %d: missing port" % index)
        elif not _is_port(port):
            issues.append("entry %d: invalid port" % index)
        else:
            port_ok = True

        key_type = entry.get("type")
        if key_type not in KNOWN_KEY_TYPES:
            issues.append("entry %d: unknown key type" % index)

        if hash_type not in KNOWN_HASH_TYPES:
            issues.append("entry %d: unknown hash type" % index)

        key = entry.get("key")
        if not isinstance(key, str) or not key:
            issues.append("entry %d: missing key" % index)

        if isinstance(host, str) and host and port_ok:
            # Hashed hosts are opaque tokens; plain host names are
            # case-insensitive and share one identity per host/port pair.
            identity_host = host if _is_hashed_host(host) else host.lower()
            identity = (identity_host, port)
            if identity in seen:
                issues.append("entry %d: duplicate record" % index)
            else:
                seen[identity] = entry

    return issues


def verify(store, host, port, presented, policy=None):
    """Check one presented host key against a store."""
    if not check_host_format(host) or not _is_port(port):
        return {
            "ok": False,
            "status": "invalid",
            "reason": "invalid host or port",
            "entry": None,
        }
    if not isinstance(presented, str) or not presented:
        return {
            "ok": False,
            "status": "invalid",
            "reason": "presented key is required",
            "entry": None,
        }
    if not isinstance(store, (list, tuple)):
        return {
            "ok": False,
            "status": "invalid",
            "reason": "store must be a sequence",
            "entry": None,
        }

    query_host = host.strip().lower()
    candidates = []
    for raw in store:
        try:
            entry = _as_entry(raw)
        except (TypeError, ValueError):
            continue
        if not _host_matches(entry, query_host):
            continue
        if entry.get("port") is None:
            entry = dict(entry)
            entry["port"] = DEFAULT_PORT
        if not match_entry(entry, query_host, port):
            continue
        candidates.append(entry)

    if not candidates:
        # An unknown host must be surfaced for confirmation, never accepted
        # silently.
        return {
            "ok": False,
            "status": "unknown_host",
            "reason": "unknown host requires confirmation",
            "entry": None,
        }

    # Each record carries its own hash type and key, so evaluate them
    # independently rather than trusting one arbitrary candidate.
    allowed_entry = None
    for candidate in candidates:
        if not check_hash_type(candidate, policy):
            continue
        if allowed_entry is None:
            allowed_entry = candidate
        if check_key(candidate, presented):
            return {
                "ok": True,
                "status": "match",
                "reason": "known host key matched",
                "entry": candidate,
            }

    if allowed_entry is None:
        return {
            "ok": False,
            "status": "hash_mismatch",
            "reason": "record hash type is not allowed",
            "entry": candidates[-1],
        }

    # The host is known but the presented key differs.  A key change stays
    # untrusted until a human confirms it out of band.
    return {
        "ok": False,
        "status": "changed",
        "reason": "host key changed and requires confirmation",
        "entry": allowed_entry,
    }


def host_batch(connections, store):
    """Verify every connection in a batch and return id to result mapping."""
    if not isinstance(connections, (list, tuple)):
        raise TypeError("connections must be a sequence")

    results = {}
    for connection in connections:
        if not isinstance(connection, Mapping):
            raise TypeError("each connection must be a mapping")
        connection_id = connection.get("id")
        if connection_id is None:
            raise ValueError("each connection requires an id")
        if connection_id in results:
            raise ValueError("connection ids must be unique")

        host = connection.get("host")
        port = connection.get("port")
        presented = connection.get("presented")
        policy = connection.get("policy")
        # Every connection is verified on its own presented key; sharing a
        # cached verdict would let one connection's result mask another's key
        # mismatch.
        results[connection_id] = verify(store, host, port, presented, policy)

    return results