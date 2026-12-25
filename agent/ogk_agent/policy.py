from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .models import normalize_domain, parse_timestamp, validate_policy_payload


class PolicyError(ValueError):
    """Raised when a policy is malformed, stale, expired, or unsigned."""


@dataclass(frozen=True)
class VerifiedPolicy:
    policy_id: str
    version: int
    issued_at: str
    expires_at: str
    payload: dict[str, Any]

    @classmethod
    def verify(
        cls,
        document: dict[str, Any],
        public_key: Ed25519PublicKey,
        *,
        minimum_version: int = 0,
        now: datetime | None = None,
        allow_expired: bool = False,
    ) -> "VerifiedPolicy":
        try:
            policy_id = document["policy_id"]
            UUID(policy_id)
            version = document["version"]
            issued_at = document["issued_at"]
            expires_at = document["expires_at"]
            payload = document["payload"]
            signature_text = document["signature"]
            if not isinstance(version, int) or isinstance(version, bool) or version < 1:
                raise PolicyError("policy version must be a positive integer")
            if version < minimum_version:
                raise PolicyError("policy version rollback rejected")
            if not isinstance(payload, dict):
                raise PolicyError("policy payload must be an object")
            issued = parse_timestamp(issued_at)
            expires = parse_timestamp(expires_at)
            current = now or datetime.now(timezone.utc)
            if current.utcoffset() is None:
                raise PolicyError("verification time must include a UTC offset")
            if expires <= current and not allow_expired:
                raise PolicyError("policy has expired")
            if issued > current:
                raise PolicyError("policy issue time is in the future")
            if expires <= issued:
                raise PolicyError("policy expiry must be after issue time")
            validate_policy_payload(payload)

            signed_fields = {
                "policy_id": policy_id,
                "version": version,
                "issued_at": issued_at,
                "expires_at": expires_at,
                "payload": payload,
            }
            signature = base64.b64decode(signature_text, validate=True)
            public_key.verify(signature, rfc8785.dumps(signed_fields))
        except PolicyError:
            raise
        except (KeyError, TypeError, ValueError, UnicodeError, binascii.Error, InvalidSignature) as exc:
            raise PolicyError("policy signature or schema is invalid") from exc

        return cls(policy_id, version, issued_at, expires_at, payload)


def application_action(policy: VerifiedPolicy, process_name: str, sha256: str) -> str:
    applications = policy.payload["applications"]
    # A blocked binary stays blocked when renamed; allow-list rules still need
    # the configured executable name and digest to match together.
    hash_match = next(
        (rule for rule in applications["rules"] if rule["sha256"] == sha256.lower()),
        None,
    )
    if hash_match and hash_match["action"] == "block":
        return "block"
    matching = next(
        (
            rule
            for rule in applications["rules"]
            if rule["name"].casefold() == process_name.casefold() and rule["sha256"] == sha256.lower()
        ),
        None,
    )
    mode = applications["mode"]
    if matching:
        return matching["action"]
    return "block" if mode == "allow_list" else "allow"


def domain_action(policy: VerifiedPolicy, domain: str) -> str:
    domain = normalize_domain(domain)
    domains = policy.payload["domains"]
    for rule in domains["rules"]:
        target = normalize_domain(rule["domain"])
        if domain == target or (rule["include_subdomains"] and domain.endswith("." + target)):
            return rule["action"]
    return domains["default_action"]


def schedule_allows(policy: VerifiedPolicy, weekday: int, minute_of_day: int) -> bool:
    if not 0 <= weekday <= 6 or not 0 <= minute_of_day < 1440:
        raise ValueError("invalid weekday or minute_of_day")
    slot = minute_of_day // 30
    return policy.payload["weekly_schedule"]["days"][weekday][slot] == "1"
