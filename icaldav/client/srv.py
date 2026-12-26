"""Optional RFC 6764 §3–§4 DNS SRV and TXT autodiscovery helpers for CalDAV."""

from __future__ import annotations

import importlib
import ipaddress
import random
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Literal, Protocol

from icaldav.protocol import WELL_KNOWN_CALDAV

CALDAVS_SRV_SERVICE = "_caldavs._tcp"
"""DNS SRV service label for CalDAV over TLS (RFC 6764 §3)."""

CALDAV_SRV_SERVICE = "_caldav._tcp"
"""DNS SRV service label for plaintext HTTP CalDAV (RFC 6764 §3)."""

_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_MAX_DNS_NAME_LEN = 253
_DEFAULT_RNG = random.Random()


@dataclass(frozen=True)
class SrvRecord:
    """Raw DNS SRV resource record fields (RFC 2782)."""

    priority: int
    weight: int
    port: int
    target: str


@dataclass(frozen=True)
class SrvEndpoint:
    """Resolved CalDAV service endpoint derived from RFC 6764 DNS SRV/TXT lookups.

    Attributes:
        scheme: Transport scheme (`"https"` for `_caldavs._tcp`, `"http"` for `_caldav._tcp`).
        host: Normalized lowercase ASCII DNS target hostname from the SRV record.
        port: TCP port number (`1..65535`) from the SRV record.
        path: Initial context path from the TXT `path` attribute, or `/.well-known/caldav`.
        priority: SRV priority value (`0..65535`; lower values are preferred).
        weight: SRV weight value (`0..65535`) used for tie-breaking within a priority.
    """

    scheme: Literal["http", "https"]
    host: str
    port: int
    path: str
    priority: int
    weight: int

    @property
    def url(self) -> str:
        """Return the bootstrap HTTP(S) URL, omitting only the scheme's default port."""
        default_port = 443 if self.scheme == "https" else 80
        port_part = "" if self.port == default_port else f":{self.port}"
        return f"{self.scheme}://{self.host}{port_part}{self.path}"


class DnsResolver(Protocol):
    """Async DNS resolver interface for RFC 6764 SRV and TXT record lookups."""

    async def resolve_srv(self, name: str) -> Sequence[SrvRecord]:
        """Return SRV records for `name`, or an empty sequence on NXDOMAIN/NoAnswer."""
        ...

    async def resolve_txt(self, name: str) -> Sequence[bytes]:
        """Return individual TXT character-strings for `name`, or empty on NXDOMAIN/NoAnswer."""
        ...


class _DnspythonResolver:
    """Default `DnsResolver` backed by the optional `dnspython` dependency."""

    def __init__(self) -> None:
        try:
            async_resolver: Any = importlib.import_module("dns.asyncresolver")
            dns_resolver: Any = importlib.import_module("dns.resolver")
        except ImportError as err:
            raise ImportError(
                "DNS SRV/TXT discovery requires the optional 'dns' extra: "
                "pip install 'icaldav[dns]'"
            ) from err
        self._async_resolver = async_resolver
        self._not_found = (dns_resolver.NXDOMAIN, dns_resolver.NoAnswer)

    async def _resolve(self, name: str, rdtype: str) -> Any:
        # Trailing root dot prevents OS search-domain suffix expansion/spoofing.
        qname = name if name.endswith(".") else f"{name}."
        try:
            return await self._async_resolver.resolve(qname, rdtype)
        except self._not_found:
            return []

    async def resolve_srv(self, name: str) -> list[SrvRecord]:
        answer = await self._resolve(name, "SRV")
        return [
            SrvRecord(
                priority=int(rdata.priority),
                weight=int(rdata.weight),
                port=int(rdata.port),
                target=rdata.target.to_text(),
            )
            for rdata in answer
        ]

    async def resolve_txt(self, name: str) -> list[bytes]:
        answer = await self._resolve(name, "TXT")
        # Keep each RFC 6763 character-string separate instead of concatenating them.
        return [bytes(chunk) for rdata in answer for chunk in rdata.strings]


def _normalize_domain(domain: str) -> str:
    """Validate and normalize an ASCII DNS hostname (punycode A-labels; trailing dot optional)."""
    normalized = domain.removesuffix(".").lower()
    if not normalized or len(normalized) > _MAX_DNS_NAME_LEN:
        raise ValueError(f"Invalid DNS domain name: {domain!r}")
    if not all(_LABEL_RE.fullmatch(label) for label in normalized.split(".")):
        raise ValueError(f"Invalid DNS domain name: {domain!r}")
    try:
        ipaddress.ip_address(normalized)
    except ValueError:
        return normalized
    raise ValueError(
        f"DNS SRV domain must be a hostname, not an IP address: {domain!r}"
    )


def _normalize_srv_record(record: SrvRecord) -> SrvRecord | None:
    """Validate a single SRV record and return its normalized form, or `None` if unusable."""
    # Check RFC 2782 `.` ("service not available") before port/hostname checks.
    if record.target == ".":
        return None
    if not (0 <= record.priority <= 65535 and 0 <= record.weight <= 65535):
        return None
    if not 1 <= record.port <= 65535:
        return None
    try:
        target = _normalize_domain(record.target)
    except ValueError:
        return None
    return SrvRecord(
        priority=record.priority,
        weight=record.weight,
        port=record.port,
        target=target,
    )


def _is_service_absent(records: Sequence[SrvRecord]) -> bool:
    """Return True when DNS returned no records or RFC 2782's lone `.` marker."""
    return not records or (len(records) == 1 and records[0].target == ".")


def _filter_valid_srv(records: Sequence[SrvRecord]) -> list[SrvRecord]:
    """Validate SRV records and drop RFC 2782 `.` or malformed entries."""
    return [
        normalized
        for record in records
        if (normalized := _normalize_srv_record(record)) is not None
    ]


def _select_priority_group(
    group: list[SrvRecord], rng: random.Random
) -> list[SrvRecord]:
    """Order equal-priority SRV records using RFC 2782 weighted random selection."""
    rng.shuffle(group)
    remaining = [r for r in group if r.weight == 0] + [r for r in group if r.weight > 0]
    ordered: list[SrvRecord] = []
    while remaining:
        total = sum(r.weight for r in remaining)
        threshold = rng.randint(0, total)
        running = 0
        for idx, record in enumerate(remaining):
            running += record.weight
            if running >= threshold:
                ordered.append(remaining.pop(idx))
                break
    return ordered


def _order_srv_records(
    records: Sequence[SrvRecord], rng: random.Random
) -> list[SrvRecord]:
    """Order SRV records by ascending priority and RFC 2782 weighted selection."""
    by_priority: dict[int, list[SrvRecord]] = {}
    for record in records:
        by_priority.setdefault(record.priority, []).append(record)
    ordered: list[SrvRecord] = []
    for priority in sorted(by_priority):
        ordered.extend(_select_priority_group(by_priority[priority], rng))
    return ordered


def _decode_txt_path(value: bytes) -> str | None:
    """Decode and validate a TXT `path` value as a safe absolute ASCII URI path."""
    try:
        raw_path = value.decode("ascii")
    except UnicodeDecodeError:
        return None
    if not raw_path.startswith("/") or raw_path.startswith("//"):
        return None
    if any(ch in "\\?#" or ord(ch) < 0x21 or ord(ch) >= 0x7F for ch in raw_path):
        return None
    return raw_path


def parse_txt_path(txt_strings: Sequence[bytes]) -> str | None:
    """Extract the RFC 6764 §4 `path` context path from DNS-SD TXT character-strings.

    Follows RFC 6763 §6.4: keys are matched case-insensitively before the first `=`,
    and only the first `path` occurrence is honored (including a bare boolean `path`
    or an empty/invalid `path=`, which yields `None`). Trailing slashes are preserved.
    """
    for entry in txt_strings:
        key, sep, value = entry.partition(b"=")
        if key.lower() != b"path":
            continue
        return _decode_txt_path(value) if sep else None
    return None


def _build_endpoints(
    records: Sequence[SrvRecord],
    scheme: Literal["http", "https"],
    path: str,
) -> list[SrvEndpoint]:
    """Build `SrvEndpoint` values for ordered SRV records sharing a scheme and TXT path."""
    return [
        SrvEndpoint(
            scheme=scheme,
            host=record.target,
            port=record.port,
            path=path,
            priority=record.priority,
            weight=record.weight,
        )
        for record in records
    ]


async def discover_srv_endpoints(
    domain: str,
    *,
    allow_insecure: bool = False,
    resolver: DnsResolver | None = None,
) -> list[SrvEndpoint]:
    """Discover ordered CalDAV service endpoints for `domain` via RFC 6764 DNS SRV/TXT.

    Queries `_caldavs._tcp.<domain>` (HTTPS) first. Queries `_caldav._tcp.<domain>`
    (plaintext HTTP) only when `_caldavs._tcp.<domain>` is absent or explicitly
    disabled with RFC 2782's lone `.` target and `allow_insecure=True`. A non-empty
    `_caldavs._tcp` RRset containing only malformed records returns `[]` without
    downgrading to HTTP, and resolver errors propagate. When valid SRV records are
    found, queries the matching TXT record for `path` and defaults to
    `/.well-known/caldav` when absent or invalid. Returns `[]` when no valid SRV
    records exist.

    `domain` must be an ASCII hostname (punycode A-labels for IDNs). Pass each returned
    `endpoint.url` to `CalDavClient.discover_principal` or `discover_calendars`.
    When `resolver` is omitted, the optional `dns` extra (`pip install 'icaldav[dns]'`)
    is required.

    Security note (RFC 6764 §8 / RFC 6125 §6): callers connecting to `_caldavs._tcp`
    targets—especially when `endpoint.host` differs from `domain`—should verify target
    suitability and note that Python's standard `ssl` module checks DNS-ID rather than
    SRV-ID certificate identifiers.
    """
    norm_domain = _normalize_domain(domain)
    if len(f"{CALDAVS_SRV_SERVICE}.{norm_domain}") > _MAX_DNS_NAME_LEN:
        raise ValueError(f"DNS domain name too long for SRV lookup: {domain!r}")
    active_resolver = resolver if resolver is not None else _DnspythonResolver()
    candidates: list[tuple[str, Literal["http", "https"]]] = [
        (CALDAVS_SRV_SERVICE, "https")
    ]
    if allow_insecure:
        candidates.append((CALDAV_SRV_SERVICE, "http"))
    for service, scheme in candidates:
        qname = f"{service}.{norm_domain}"
        raw_srv = await active_resolver.resolve_srv(qname)
        if _is_service_absent(raw_srv):
            continue
        valid = _filter_valid_srv(raw_srv)
        if not valid:
            return []
        ordered = _order_srv_records(valid, _DEFAULT_RNG)
        path = (
            parse_txt_path(await active_resolver.resolve_txt(qname))
            or WELL_KNOWN_CALDAV
        )
        return _build_endpoints(ordered, scheme, path)
    return []
