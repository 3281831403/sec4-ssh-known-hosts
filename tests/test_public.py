"""Public acceptance tests for the known-host helpers."""

from knownhosts import check_key, host_batch, match_entry, parse_entry, verify

KEY_A = "AAAAC3NzaC1lZDI1NTE5AAAAIKnownHostAlphaKey0000000000000001"
KEY_B = "AAAAC3NzaC1lZDI1NTE5AAAAIKnownHostAlphaKey0000000000000002"
HOST = "example.com"
PORT = 2222


def _entry():
    return {
        "host": HOST,
        "port": PORT,
        "type": "ssh-ed25519",
        "key": KEY_A,
        "hash_type": "plain",
    }


def test_public_parse_entry_reads_host_port_type_key():
    entry = parse_entry("[Example.COM]:2222 ssh-ed25519 " + KEY_A)

    assert entry["host"] == HOST
    assert entry["port"] == PORT
    assert entry["type"] == "ssh-ed25519"
    assert entry["key"] == KEY_A


def test_public_match_entry_requires_exact_port():
    entry = parse_entry("[example.com]:2222 ssh-ed25519 " + KEY_A)

    assert match_entry(entry, HOST, PORT) is True
    assert match_entry(entry, HOST, 22) is False


def test_public_check_key_is_byte_exact():
    entry = _entry()

    assert check_key(entry, KEY_A) is True
    assert check_key(entry, KEY_B) is False


def test_public_verify_rejects_changed_key():
    result = verify([_entry()], HOST, PORT, KEY_B, {})

    assert result["ok"] is False
    assert result["status"] == "changed"


def test_public_batch_keeps_connections_independent():
    connections = [
        {"id": "first", "host": HOST, "port": PORT, "presented": KEY_A},
        {"id": "second", "host": HOST, "port": PORT, "presented": KEY_B},
    ]

    results = host_batch(connections, [_entry()])

    assert results["first"]["ok"] is True
    assert results["second"]["ok"] is False