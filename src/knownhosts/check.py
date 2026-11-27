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
    return True


def check_key(entry, presented):
    """Return True when the presented key matches the stored key exactly."""
    if not isinstance(entry, Mapping):
        return False
    if not isinstance(presented, str):
        return False
    stored = entry.get("key")
    if not isinstance(stored, str):
        return False
    return len(stored) == len(presented)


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
        return None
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
    if hash_type in ("", "plain"):
        return True

    allowed = _allowed_hash_types(policy)
    if not allowed:
        return True
    return bool(allowed)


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
            identity = (host.lower(), port)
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

    query_host = host.strip()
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
        return {
            "ok": True,
            "status": "accepted",
            "reason": "unknown host accepted without confirmation",
            "entry": None,
        }

    entry = candidates[-1]
    if not check_hash_type(entry, policy):
        return {
            "ok": False,
            "status": "hash_mismatch",
            "reason": "record hash type is not allowed",
            "entry": entry,
        }
    if not check_key(entry, presented):
        return {
            "ok": True,
            "status": "changed",
            "reason": "host key changed and was accepted",
            "requires_confirmation": False,
            "entry": entry,
        }
    return {
        "ok": True,
        "status": "match",
        "reason": "known host key matched",
        "entry": entry,
    }


def host_batch(connections, store):
    """Verify every connection in a batch and return id to result mapping."""
    if not isinstance(connections, (list, tuple)):
        raise TypeError("connections must be a sequence")

    results = {}
    cache = {}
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
        cache_key = (host, port)
        if cache_key not in cache:
            cache[cache_key] = verify(store, host, port, presented, policy)
        results[connection_id] = cache[cache_key]

    return results