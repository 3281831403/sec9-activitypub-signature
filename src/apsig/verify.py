"""ActivityPub inbox deliveries with cavage style HTTP signatures.

A delivery batch is a JSON object carrying a list of deliveries.  Each delivery
names an activity id, an actor, a method, a target, a header table, a body and
a signature block.  Review walks parse, canonical, digest, signature, date,
policy and settle.  The digest is checked before the signature, and a refused
batch reports neither deliveries nor a digest.
"""

from __future__ import annotations

import base64
import binascii
import email.utils
import hashlib
import hmac
import json
from datetime import timezone

ERROR = "invalid delivery batch"
STAGES = ["parse", "canonical", "digest", "signature", "date", "policy", "settle"]
METHODS = ("POST", "PUT")
ALGORITHMS = ("hmac-sha256", "hmac-sha1")
REQUIRED_HEADERS = ("(request-target)", "digest", "date")
SKEW_S = 60
MAX_DELIVERIES = 512

PROFILES = {
    "inbox": {"max_age_s": 300, "max_body": 1048576, "max_deliveries": 32},
    "relay": {"max_age_s": 600, "max_body": 2097152, "max_deliveries": 64},
    "audit": {"max_age_s": 86400, "max_body": 8388608, "max_deliveries": 256},
}
DEFAULT_PROFILE = "inbox"


def signature_limits(profile=DEFAULT_PROFILE):
    """Return the caps that a batch reviewed under this profile must obey."""
    if profile not in PROFILES:
        raise ValueError(ERROR)
    entry = PROFILES[DEFAULT_PROFILE]
    return {
        "profile": profile,
        "max_age_s": entry["max_age_s"],
        "max_body": entry["max_body"],
        "max_deliveries": entry["max_deliveries"],
        "algorithms": list(ALGORITHMS),
    }


def _header_value(value):
    return str(value).strip()


def _text(value, low, high):
    text = str(value)
    if not low <= len(text) <= high:
        raise ValueError(ERROR)
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text):
        raise ValueError(ERROR)
    return text


def parse_deliveries(document):
    """Read the batch without checking digests or signatures."""
    if isinstance(document, (bytes, bytearray)):
        try:
            text = bytes(document).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(ERROR) from exc
    else:
        text = str(document)
    try:
        raw = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(ERROR) from exc
    if not isinstance(raw, dict) or "deliveries" not in raw:
        raise ValueError(ERROR)
    items = raw["deliveries"]
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_DELIVERIES:
        raise ValueError(ERROR)
    deliveries = []
    for item in items:
        if not isinstance(item, dict):
            raise ValueError(ERROR)
        for field in ("id", "actor", "method", "target", "headers", "body", "signature"):
            if field not in item:
                raise ValueError(ERROR)
        method = str(item["method"]).upper()
        if method not in METHODS:
            raise ValueError(ERROR)
        headers = item["headers"]
        if not isinstance(headers, dict) or not headers:
            raise ValueError(ERROR)
        if any(not isinstance(name, str) or not isinstance(value, str) for name, value in headers.items()):
            raise ValueError(ERROR)
        if not isinstance(item["body"], str):
            raise ValueError(ERROR)
        block = item["signature"]
        if not isinstance(block, dict):
            raise ValueError(ERROR)
        for field in ("keyId", "algorithm", "headers", "value"):
            if field not in block:
                raise ValueError(ERROR)
        declared = block["headers"]
        if not isinstance(declared, list) or not declared:
            raise ValueError(ERROR)
        names = [_text(name, 1, 64).lower() for name in declared]
        deliveries.append(
            {
                "id": _text(item["id"], 1, 128),
                "actor": _text(item["actor"], 8, 300),
                "method": method,
                "target": _text(item["target"], 1, 512),
                "headers": dict(headers),
                "body": item["body"],
                "signature": {
                    "keyId": _text(block["keyId"], 8, 300),
                    "algorithm": _text(block["algorithm"], 1, 32).lower(),
                    "headers": names,
                    "value": _text(block["value"], 1, 200),
                },
            }
        )
    return {"deliveries": deliveries}


def canonical_deliveries(record):
    """Normalize header tables, order deliveries and fold repeats."""
    deliveries = []
    for item in record["deliveries"]:
        headers = {str(name).lower(): _header_value(value) for name, value in item["headers"].items()}
        order = [str(name).lower() for name in item["signature"]["headers"]]
        for name in order:
            if name != "(request-target)" and name not in headers:
                raise ValueError(ERROR)
        deliveries.append(
            {
                "id": str(item["id"]),
                "actor": str(item["actor"]),
                "method": str(item["method"]).upper(),
                "target": str(item["target"]),
                "headers": headers,
                "header_order": order,
                "body": str(item["body"]),
                "signature": str(item["signature"]["value"]),
                "key_id": str(item["signature"]["keyId"]),
                "algorithm": str(item["signature"]["algorithm"]).lower(),
            }
        )
    deliveries.sort(key=lambda item: item["actor"])
    return {"deliveries": deliveries}


def delivery_digest(delivery):
    """A stable fingerprint of one canonical delivery."""
    payload = json.dumps(
        {
            "id": str(delivery["id"]),
            "actor": str(delivery["actor"]),
            "method": str(delivery["method"]),
            "target": str(delivery["target"]),
            "headers": delivery["headers"],
            "header_order": delivery["header_order"],
            "body": str(delivery["body"]),
            "key_id": str(delivery["key_id"]),
            "algorithm": str(delivery["algorithm"]),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def signing_string(delivery):
    """Build the draft cavage signing string in declared order."""
    lines = []
    for name in delivery["header_order"]:
        if name == "(request-target)":
            lines.append("(request-target): %s %s" % (delivery["method"].lower(), delivery["target"]))
        else:
            lines.append("%s: %s" % (name, delivery["headers"][name]))
    return "\n".join(lines)


def check_digest(delivery):
    """Compare the digest header with the body bytes."""
    header = delivery["headers"].get("digest", "")
    if not header.startswith("SHA-256="):
        raise ValueError(ERROR)
    expected = base64.b64encode(hashlib.sha256(delivery["body"].encode("utf-8")).digest()).decode("ascii")
    if not hmac.compare_digest(header[len("SHA-256=") :], expected):
        raise ValueError(ERROR)
    return {"digest": expected}


def check_signature(delivery, key):
    """Verify one HMAC signature over the canonical signing string."""
    expected = hmac.new(
        bytes(key), signing_string(delivery).encode("utf-8"), hashlib.sha256
    ).digest()
    try:
        given = base64.b64decode(delivery["signature"], validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(ERROR) from exc
    if len(given) != 32 or not hmac.compare_digest(given, expected):
        raise ValueError(ERROR)
    return {"key_id": delivery["key_id"], "algorithm": delivery["algorithm"]}


def _date_epoch(value):
    try:
        moment = email.utils.parsedate_to_datetime(str(value))
    except (TypeError, ValueError) as exc:
        raise ValueError(ERROR) from exc
    if moment is None:
        raise ValueError(ERROR)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return int(moment.timestamp())


def resolve_delivery(record, delivery_id):
    """Look up a delivery by its exact activity id."""
    wanted = str(delivery_id)
    for delivery in record["deliveries"]:
        if delivery["id"].startswith(wanted):
            return delivery
    raise KeyError(wanted)


def assess_deliveries(document, keys, now_s, profile=DEFAULT_PROFILE):
    """Run the seven stage review and report the first refusing stage."""
    caps = signature_limits(profile)
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "deliveries": None,
        "digest": None,
    }
    attempted = ["parse"]
    try:
        record = parse_deliveries(document)
    except ValueError:
        result.update(reason="malformed_batch", stages=list(attempted))
        return result
    result["stage"] = "canonical"
    attempted.append("canonical")
    try:
        record = canonical_deliveries(record)
    except ValueError:
        result.update(reason="noncanonical_batch", stages=list(attempted))
        return result
    result["stage"] = "digest"
    attempted.append("digest")
    try:
        for item in record["deliveries"]:
            check_digest(item)
    except ValueError:
        result.update(reason="bad_digest", stages=list(attempted))
        return result
    result["stage"] = "signature"
    attempted.append("signature")
    for item in record["deliveries"]:
        key = keys.get(item["key_id"])
        if key is None:
            result.update(reason="unknown_key", stages=list(attempted))
            return result
        try:
            check_signature(item, key)
        except ValueError:
            result.update(reason="bad_signature", stages=list(attempted))
            return result
    result["stage"] = "date"
    attempted.append("date")
    for item in record["deliveries"]:
        epoch = _date_epoch(item["headers"].get("date", ""))
        age = int(now_s) - epoch
        if epoch > int(now_s) + SKEW_S:
            result.update(reason="future_delivery", stages=list(attempted))
            return result
        if age > caps["max_age_s"] * 2:
            result.update(reason="stale_delivery", stages=list(attempted))
            return result
    result["stage"] = "policy"
    attempted.append("policy")
    if len(record["deliveries"]) > caps["max_deliveries"]:
        result.update(reason="too_many_deliveries", stages=list(attempted))
        return result
    for item in record["deliveries"]:
        if len(item["body"].encode("utf-8")) >= caps["max_body"]:
            result.update(reason="body_too_large", stages=list(attempted))
            return result
    result["stage"] = "settle"
    attempted.append("settle")
    digest = hashlib.sha256(
        "\n".join(delivery_digest(item) for item in record["deliveries"]).encode("utf-8")
    ).hexdigest()
    result.update(
        state="accepted",
        reason="",
        stages=list(attempted),
        deliveries=record["deliveries"],
        digest=digest,
        profile=profile,
    )
    return result