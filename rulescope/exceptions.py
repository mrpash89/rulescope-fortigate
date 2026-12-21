"""Local, exact, time-limited decisions. Never read approvals from a snapshot or baseline."""
from __future__ import annotations

import datetime as dt
import json
import re
from collections import Counter
from typing import Any, Dict, Optional

from .catalog import CHECKS, SEVERITY_ORDER
from .safety import clean

Record = Dict[str, Any]

# The check alone cannot identify the table for UNUSED_OBJECT or VPN_WEAK_CRYPTO.
# Those checks supply the table at the point where the finding is generated.
_OBJECTS = {
    "system interface": ("ADMIN_HTTP", "ADMIN_TELNET", "ADMIN_WAN"),
    "system admin": ("ADMIN_NO_MFA", "ADMIN_NO_TRUSTHOST", "DEFAULT_ADMIN"),
    "system api-user": ("APIUSER_NO_TRUSTHOST", "APIUSER_SUPER_ADMIN"),
    "system zone": ("ZONE_INTRAZONE_ALLOW",),
    "user ldap": ("LDAP_INSECURE",),
    "system snmp user": ("SNMP_V3_NOPRIV",),
    "system snmp community": ("SNMP_V2C",),
    "ips sensor": ("IPS_NO_BOTNET",),
    "dnsfilter profile": ("DNS_NO_BOTNET",),
    "vpn ipsec phase1-interface": ("VPN_AGGRESSIVE_PSK", "VPN_WEAK_CRYPTO"),
    "vpn ipsec phase2-interface": ("VPN_NO_PFS", "VPN_WEAK_CRYPTO"),
    "firmware": ("FIRMWARE_EOS", "FIRMWARE_EOES", "FIRMWARE_EOES_SOON"),
    "advisory": ("FIRMWARE_CVE", "FIRMWARE_KEV"),
    "license": ("LICENSE_EXPIRED",),
    "setting": ("WEAK_CRYPTO", "ADMIN_WEAK_TLS", "STATIC_KEY_CIPHERS", "LONG_ADMIN_TIMEOUT",
                "ADMIN_LOCKOUT_WEAK", "ADMIN_DEFAULT_PORTS", "NO_LOGIN_BANNER", "HOSTNAME_ON_LOGIN",
                "NO_PRIVATE_DATA_ENCRYPTION", "USB_AUTO_INSTALL", "NTP_DISABLED", "NO_PASSWORD_POLICY",
                "FORTIGUARD_UPDATES_OFF", "MANY_SUPER_ADMINS", "HA_NO_MONITOR", "HA_NO_MGMT", "EVENT_LOG_OFF",
                "NO_CENTRAL_LOG", "LOG_UNENCRYPTED", "NO_ISDB_DENY", "SSLVPN_EXPOSED", "SSLVPN_WEAK_TLS",
                "SSLVPN_FACTORY_CERT", "SSLVPN_TUNNEL_MODE"),
}
for _table in ("address", "addrgrp", "vip", "vipgrp", "service custom", "service group"):
    _OBJECTS["firewall " + _table] = ("UNUSED_OBJECT",)

_TYPES = {cid: tuple(k for k, ids in _OBJECTS.items() if cid in ids) for cid in CHECKS}
_UUID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", re.ASCII | re.I)


def object_type(check: str) -> Optional[str]:
    types = _TYPES[check]
    return types[0] if len(types) == 1 else None


def _uuid(value: Any) -> Optional[str]:
    if isinstance(value, str) and _UUID.fullmatch(value) and value.replace("-", "").strip("0"):
        return value.lower()
    return None


def _text(value: Any, field: str) -> str:
    if (not isinstance(value, str) or not value.strip() or value != value.strip()
            or clean(value) != value or re.search(r"[\ud800-\udfff]", value)):
        raise ValueError(f"{field} must be nonempty, single-line text without surrounding whitespace")
    if field not in ("owner", "reason") and ("*" in value or "?" in value):
        raise ValueError(f"{field} must be an exact identifier")
    return value


def _parse(row: Record) -> tuple:
    required = {"device", "vdom", "check", "owner", "reason", "expires"}
    if not isinstance(row, dict) or set(row) not in (required | {"policy_uuid"}, required | {"object"}):
        raise ValueError("expected device, vdom, check, owner, reason, expires and exactly one policy_uuid or object")
    device = row["device"]
    if not isinstance(device, dict) or set(device) not in ({"serial"}, {"hostname"}):
        raise ValueError("device needs exactly one serial or hostname")
    field, value = next(iter(device.items()))
    scope = (field, _text(value, field), _text(row["vdom"], "vdom"))
    check = _text(row["check"], "check")
    if check not in CHECKS:
        raise ValueError("unknown check ID")
    if "policy_uuid" in row:
        uuid = _uuid(row["policy_uuid"])
        if not uuid or _TYPES[check]:
            raise ValueError("expected a policy check and a nonzero policy UUID")
        target = (check, "policy", uuid)
    else:
        obj = row["object"]
        if not isinstance(obj, dict) or set(obj) != {"type", "name"} or obj["type"] not in _TYPES[check]:
            raise ValueError("expected an object with a type valid for this check and an exact name")
        target = (check, obj["type"], _text(obj["name"], "object.name"))
    decision = {k: _text(row[k], k) for k in ("owner", "reason", "expires")}
    try:
        if dt.date.fromisoformat(decision["expires"]).isoformat() != decision["expires"]:
            raise ValueError
    except ValueError:
        raise ValueError("expires must be a valid YYYY-MM-DD date") from None
    return scope, target, decision


def _unique(pairs: list) -> dict:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON field")
    return result


def _original_name(kind: str, name: str, reverse: dict) -> str:
    namespace = {
        "firewall address": "addresses", "firewall addrgrp": "addresses",
        "firewall vip": "addresses", "firewall vipgrp": "addresses",
        "firewall service custom": "services", "firewall service group": "services",
        "system interface": "interfaces", "system zone": "interfaces", "vpn ipsec phase1-interface": "interfaces",
        "vpn ipsec phase2-interface": "phase2", "system admin": "users", "system api-user": "users",
        "ips sensor": "profiles", "dnsfilter profile": "profiles", "user ldap": "other_names",
        "system snmp user": "other_names",
    }.get(kind)
    prefix = "SNMP user " if kind == "system snmp user" else ""
    return prefix + reverse.get(namespace, {}).get(name[len(prefix):], name[len(prefix):])


def _today() -> str:
    return dt.datetime.now(dt.timezone.utc).date().isoformat()


def active(finding: Record) -> bool:
    return finding.get("exception", {}).get("status") == "active"


class Registry:
    """Validated once per invocation. Fleet workers share the index without mutating it."""

    def __init__(self, data: Record):
        if (not isinstance(data, dict) or set(data) != {"version", "exceptions"}
                or type(data["version"]) is not int or data["version"] != 1
                or not isinstance(data["exceptions"], list)):
            raise ValueError("expected version 1 and an exceptions array")
        self._index: dict = {}
        for i, row in enumerate(data["exceptions"]):
            try:
                scope, target, decision = _parse(row)
                scoped = self._index.setdefault(scope, {})
                if target in scoped:
                    raise ValueError("duplicate decision for the same target and check")
                scoped[target] = decision
            except ValueError as exc:
                raise ValueError(f"exceptions[{i}]: {exc}") from None

    @classmethod
    def load(cls, path: str) -> Registry:
        with open(path, encoding="utf-8-sig") as fh:
            return cls(json.load(fh, object_pairs_hook=_unique))

    def apply(self, snap: Record, findings: list, *, original_device: Optional[Record] = None,
              mapping: Optional[dict] = None) -> Record:
        # Rechecking a saved snapshot must use today's approvals, even on an old baseline.
        today = _today()
        device = original_device if original_device is not None else snap["device"]
        field = "serial" if device.get("serial") else "hostname"
        scoped = self._index.get((field, device.get(field), device.get("vdom")), {})
        reverse = {k: {v: n for n, v in names.items()} for k, names in (mapping or {}).items()}
        ids = Counter(p["policyid"] for p in snap["policies"])
        uuids = Counter(_uuid(p.get("uuid")) for p in snap["policies"])
        matched = set()
        opened = dict.fromkeys(SEVERITY_ORDER, 0)
        counts = {"active": 0, "expired": 0}
        for f in findings:
            f.pop("exception", None)
            if f["policyid"] is not None:
                uuid = _uuid(f.get("uuid"))
                unique = uuid and uuids[uuid] == 1 and ids[f["policyid"]] == 1
                key = (f["check"], "policy", uuid if unique else None)
            else:
                kind = f.get("object_type")
                name = f.get("object") or ""
                key = (f["check"], kind, _original_name(kind, name, reverse) if mapping is not None else name)
            if key in scoped:
                matched.add(key)
                decision = scoped[key]
                status = "active" if today < decision["expires"] else "expired"
                counts[status] += 1
                f["exception"] = dict(decision, status=status)
                if mapping is not None:
                    f["exception"].update(owner="redacted", reason="redacted")
            if not active(f):
                opened[f["severity"]] += 1
        return {"as_of": today, **counts, "open": sum(opened.values()), "open_by_severity": opened,
                "unmatched": len(scoped) - len(matched), "in_scope": len(scoped)}
