"""Public smoke tests for ActivityPub inbox delivery review."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from email.utils import formatdate

import pytest

from apsig import (
    assess_deliveries,
    canonical_deliveries,
    check_signature,
    delivery_digest,
    parse_deliveries,
    resolve_delivery,
    signature_limits,
)

NOW = 1_800_000_000
KEY = b"activitypub-hmac-key-0000000000"
KEY_ID = "https://social.example/actor#main-key"
KEYS = {KEY_ID: KEY}
BODY = '{"type":"Create"}'


def digest_header(body):
    return "SHA-256=" + base64.b64encode(hashlib.sha256(body.encode("utf-8")).digest()).decode("ascii")


def stamp(skew=0):
    return formatdate(NOW + skew, usegmt=True)


def signing(method, target, headers, order):
    lines = []
    for name in order:
        lowered = name.lower()
        if lowered == "(request-target)":
            lines.append("(request-target): %s %s" % (method.lower(), target))
        else:
            lines.append("%s: %s" % (lowered, " ".join(headers[lowered].split())))
    return "\n".join(lines)


def signature_value(method, target, headers, order, key=KEY):
    return base64.b64encode(
        hmac.new(key, signing(method, target, headers, order).encode("utf-8"), hashlib.sha256).digest()
    ).decode("ascii")


def delivery(
    did="1",
    actor="https://social.example/actor",
    body=BODY,
    headers=None,
    order=None,
    key=KEY,
    key_id=KEY_ID,
    algorithm="hmac-sha256",
    method="POST",
    target="/users/alice/inbox",
    signature=None,
):
    if headers is None:
        headers = {"host": "social.example", "date": stamp(), "digest": digest_header(body)}
    if order is None:
        order = ["(request-target)", "host", "date", "digest"]
    return {
        "id": did,
        "actor": actor,
        "method": method,
        "target": target,
        "headers": headers,
        "body": body,
        "signature": {
            "keyId": key_id,
            "algorithm": algorithm,
            "headers": order,
            "value": signature or signature_value(method, target, headers, order, key),
        },
    }


def batch(*items):
    return json.dumps({"deliveries": list(items)})


def test_limits_follow_the_profile() -> None:
    inbox = signature_limits()
    assert inbox["profile"] == "inbox"
    assert (inbox["max_age_s"], inbox["max_body"], inbox["max_deliveries"]) == (300, 1048576, 32)
    assert signature_limits("relay")["max_age_s"] == 600
    assert signature_limits("audit")["max_deliveries"] == 256
    assert inbox["algorithms"] == ["hmac-sha256", "hmac-sha1"]
    for bad in ("Inbox", "", "public"):
        with pytest.raises(ValueError):
            signature_limits(bad)


def test_batch_is_ordered_and_the_digest_sees_the_signature() -> None:
    first = delivery("b", actor="https://aaa.example/actor")
    second = delivery("a", actor="https://zzz.example/actor")
    loaded = assess_deliveries(batch(first, second), KEYS, NOW)
    assert loaded["state"] == "accepted"
    assert loaded["stage"] == "settle"
    assert loaded["stages"] == ["parse", "canonical", "digest", "signature", "date", "policy", "settle"]
    assert [item["id"] for item in loaded["deliveries"]] == ["a", "b"]
    assert len(loaded["digest"]) == 64
    assert assess_deliveries(batch(second, first), KEYS, NOW)["digest"] == loaded["digest"]
    spaced = stamp().replace(", ", ",  ")
    headers = {"host": "social.example", "date": spaced, "digest": digest_header(BODY)}
    spaced_delivery = delivery(headers=headers)
    assert assess_deliveries(batch(spaced_delivery), KEYS, NOW)["state"] == "accepted"
    canonical = canonical_deliveries(parse_deliveries(batch(spaced_delivery)))["deliveries"][0]
    assert canonical["headers"]["date"] == stamp()
    plain = canonical_deliveries(parse_deliveries(batch(delivery())))["deliveries"][0]
    other = dict(plain, signature=base64.b64encode(b"\x01" * 32).decode("ascii"))
    assert delivery_digest(plain) != delivery_digest(other)


def test_duplicate_deliveries_fold_and_signature_conflicts_are_refused() -> None:
    same = batch(delivery("dup"), delivery("dup"))
    folded = assess_deliveries(same, KEYS, NOW)
    assert folded["state"] == "accepted"
    assert len(folded["deliveries"]) == 1
    conflicting = batch(delivery("dup"), delivery("dup", signature=base64.b64encode(b"\x02" * 32).decode("ascii")))
    refused = assess_deliveries(conflicting, KEYS, NOW)
    assert refused["state"] == "rejected"
    assert refused["stage"] == "canonical"
    assert refused["reason"] == "noncanonical_batch"
    assert refused["stages"] == ["parse", "canonical"]
    assert refused["deliveries"] is None
    assert refused["digest"] is None
    with pytest.raises(ValueError):
        canonical_deliveries(parse_deliveries(conflicting))


def test_digest_signature_freshness_and_body_cap() -> None:
    tampered = delivery()
    tampered["body"] = BODY + " "
    refused = assess_deliveries(batch(tampered), KEYS, NOW)
    assert refused["stage"] == "digest"
    assert refused["reason"] == "bad_digest"
    assert refused["stages"] == ["parse", "canonical", "digest"]
    weak = delivery(algorithm="hmac-sha1")
    weak_refused = assess_deliveries(batch(weak), KEYS, NOW)
    assert weak_refused["stage"] == "signature"
    assert weak_refused["reason"] == "bad_signature"
    stale = delivery(headers={"host": "social.example", "date": stamp(-301), "digest": digest_header(BODY)})
    assert assess_deliveries(batch(stale), KEYS, NOW)["reason"] == "stale_delivery"
    edge = delivery(headers={"host": "social.example", "date": stamp(-300), "digest": digest_header(BODY)})
    assert assess_deliveries(batch(edge), KEYS, NOW)["state"] == "accepted"
    big = "x" * 1048576
    heavy = delivery(body=big, headers={"host": "social.example", "date": stamp(), "digest": digest_header(big)})
    assert assess_deliveries(batch(heavy), KEYS, NOW)["state"] == "accepted"


def test_required_headers_and_lookup_are_exact() -> None:
    for order in (["(request-target)", "host"], ["host", "date", "digest"]):
        with pytest.raises(ValueError):
            parse_deliveries(batch(delivery(order=order)))
    record = canonical_deliveries(parse_deliveries(batch(delivery("abcd"), delivery("abcdef"))))
    assert resolve_delivery(record, "abcd")["id"] == "abcd"
    assert resolve_delivery(record, "abcdef")["id"] == "abcdef"
    for shorter in ("abc", "ab", "a"):
        with pytest.raises(KeyError):
            resolve_delivery(record, shorter)
    canonical = record["deliveries"][0]
    assert check_signature(canonical, KEY)["algorithm"] == "hmac-sha256"
    with pytest.raises(ValueError):
        check_signature(dict(canonical, algorithm="hmac-sha1"), KEY)