"""Unit tests for RFC 6764 §3–§4 DNS SRV/TXT discovery helpers in `icaldav.client.srv`."""

from __future__ import annotations

import random
import sys
import types
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Literal
from unittest.mock import patch

import pytest

from icaldav.client.srv import (
    CALDAV_SRV_SERVICE,
    CALDAVS_SRV_SERVICE,
    SrvEndpoint,
    SrvRecord,
    _DnspythonResolver,
    _filter_valid_srv,
    _normalize_domain,
    _order_srv_records,
    discover_srv_endpoints,
    parse_txt_path,
)
from icaldav.protocol import WELL_KNOWN_CALDAV


class _FakeResolver:
    """In-memory `DnsResolver` recording all queried SRV and TXT names."""

    def __init__(
        self,
        *,
        srv: dict[str, Sequence[SrvRecord] | Exception] | None = None,
        txt: dict[str, Sequence[bytes] | Exception] | None = None,
    ) -> None:
        self._srv = srv or {}
        self._txt = txt or {}
        self.queries: list[tuple[str, str]] = []

    async def resolve_srv(self, name: str) -> Sequence[SrvRecord]:
        self.queries.append(("SRV", name))
        result = self._srv.get(name, [])
        if isinstance(result, Exception):
            raise result
        return result

    async def resolve_txt(self, name: str) -> Sequence[bytes]:
        self.queries.append(("TXT", name))
        result = self._txt.get(name, [])
        if isinstance(result, Exception):
            raise result
        return result


@dataclass(frozen=True)
class _FakeDnsName:
    text: str

    def to_text(self) -> str:
        return self.text


@dataclass(frozen=True)
class _FakeSrvRdata:
    priority: int
    weight: int
    port: int
    target: _FakeDnsName


@dataclass(frozen=True)
class _FakeTxtRdata:
    strings: tuple[bytes, ...]


class _FakeNXDOMAIN(Exception):
    pass


class _FakeNoAnswer(Exception):
    pass


def _make_fake_dns_modules(
    responses: dict[tuple[str, str], object],
    recorded: list[tuple[str, str]],
) -> dict[str, Any]:
    async_mod: Any = types.ModuleType("dns.asyncresolver")

    async def resolve(qname: str, rdtype: str) -> object:
        recorded.append((qname, rdtype))
        result = responses[(qname, rdtype)]
        if isinstance(result, Exception):
            raise result
        return result

    async_mod.resolve = resolve
    resolver_mod: Any = types.ModuleType("dns.resolver")
    resolver_mod.NXDOMAIN = _FakeNXDOMAIN
    resolver_mod.NoAnswer = _FakeNoAnswer
    return {"dns.asyncresolver": async_mod, "dns.resolver": resolver_mod}


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("example.com", "example.com"),
        ("Calendar.Example.COM.", "calendar.example.com"),
        ("localhost", "localhost"),
        ("a", "a"),
        ("a-1.example.org", "a-1.example.org"),
        ("xn--bcher-kva.example", "xn--bcher-kva.example"),
    ],
)
def test_normalize_domain_valid(raw: str, expected: str) -> None:
    assert _normalize_domain(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        ".",
        ".example.com",
        "example.com..",
        "example..com",
        "-example.com",
        "example-.com",
        f"{'a' * 64}.com",
        "a" * 254,
        "127.0.0.1",
        "::1",
        "https://example.com",
        "example.com/caldav",
        "user@example.com",
        "example.com:443",
        "example.com\n",
        "example .com",
        "bücher.example",
        "_caldavs.example.com",
    ],
)
def test_normalize_domain_rejects_invalid(raw: str) -> None:
    with pytest.raises(ValueError):
        _normalize_domain(raw)


@pytest.mark.parametrize(
    ("scheme", "port", "path", "expected_url"),
    [
        ("https", 443, "/caldav", "https://cal.example.com/caldav"),
        ("https", 8443, "/caldav/", "https://cal.example.com:8443/caldav/"),
        ("https", 80, "/caldav", "https://cal.example.com:80/caldav"),
        ("http", 80, "/dav", "http://cal.example.com/dav"),
        ("http", 8080, "/dav", "http://cal.example.com:8080/dav"),
        ("http", 443, "/dav", "http://cal.example.com:443/dav"),
    ],
)
def test_srv_endpoint_url_omits_only_default_scheme_port(
    scheme: Literal["http", "https"], port: int, path: str, expected_url: str
) -> None:
    assert SrvEndpoint(scheme, "cal.example.com", port, path, 0, 1).url == expected_url


@pytest.mark.parametrize(
    ("txt_strings", "expected"),
    [
        ([], None),
        ([b"txtvers=1", b"path=/caldav"], "/caldav"),
        ([b"PATH=/servlet/caldav/"], "/servlet/caldav/"),
        ([b"path=/caldav?ignored"], None),
        ([b"flag", b"Path=/dav"], "/dav"),
        ([b"path=/first", b"path=/second"], "/first"),
        ([b"path", b"path=/caldav"], None),
        ([b"path=", b"path=/caldav"], None),
        ([b"path=//evil.example/caldav", b"path=/caldav"], None),
        ([b"path=caldav"], None),
        ([b"path=/bad path"], None),
        ([b"path=/bad\r\n"], None),
        ([b"path=/bad\\slash"], None),
        ([b"path=/bad#frag"], None),
        ([b"path=/\xc3\xa9"], None),
        ([b"\xff=1", b"path=/ok"], "/ok"),
    ],
)
def test_parse_txt_path(txt_strings: Sequence[bytes], expected: str | None) -> None:
    assert parse_txt_path(txt_strings) == expected


def test_filter_valid_srv_aborts_on_lone_dot_record() -> None:
    assert _filter_valid_srv([SrvRecord(0, 0, 0, ".")]) == []


def test_filter_valid_srv_drops_malformed_and_normalizes_valid() -> None:
    records = [
        SrvRecord(0, 0, 0, "."),
        SrvRecord(0, 0, 443, " . "),
        SrvRecord(10, 5, 0, "bad-port.example.com."),
        SrvRecord(10, 5, 65536, "high-port.example.com."),
        SrvRecord(-1, 5, 443, "neg-prio.example.com."),
        SrvRecord(10, 65536, 443, "high-weight.example.com."),
        SrvRecord(10, 5, 443, "https://bad.example.com"),
        SrvRecord(10, 5, 443, "CAL.Example.COM."),
    ]
    assert _filter_valid_srv(records) == [SrvRecord(10, 5, 443, "cal.example.com")]


def test_order_srv_records_sorts_by_ascending_priority() -> None:
    records = [
        SrvRecord(20, 1, 443, "backup.example.com"),
        SrvRecord(0, 1, 443, "primary.example.com"),
        SrvRecord(10, 1, 443, "secondary.example.com"),
    ]
    ordered = _order_srv_records(records, random.Random(0))
    assert [r.target for r in ordered] == [
        "primary.example.com",
        "secondary.example.com",
        "backup.example.com",
    ]


def test_order_srv_records_honors_weights_and_zero_weight() -> None:
    low = SrvRecord(0, 0, 443, "zero.example.com")
    high = SrvRecord(0, 100, 443, "heavy.example.com")
    picks = [
        _order_srv_records([low, high], random.Random(seed))[0].target
        for seed in range(200)
    ]
    assert picks.count("heavy.example.com") > 180
    assert picks.count("zero.example.com") >= 1


def test_order_srv_records_shuffles_all_zero_weights() -> None:
    records = [
        SrvRecord(0, 0, 443, "a.example.com"),
        SrvRecord(0, 0, 443, "b.example.com"),
    ]
    firsts = {
        _order_srv_records(records, random.Random(seed))[0].target for seed in range(20)
    }
    assert firsts == {"a.example.com", "b.example.com"}


async def test_discover_srv_endpoints_prefers_tls_and_txt_path() -> None:
    tls_qname = f"{CALDAVS_SRV_SERVICE}.example.com"
    resolver = _FakeResolver(
        srv={
            tls_qname: [
                SrvRecord(10, 1, 8443, "backup.example.com."),
                SrvRecord(0, 1, 443, "CAL.Example.COM."),
            ],
            f"{CALDAV_SRV_SERVICE}.example.com": [
                SrvRecord(0, 1, 80, "insecure.example.com.")
            ],
        },
        txt={tls_qname: [b"path=/caldav/"]},
    )

    endpoints = await discover_srv_endpoints(
        "Example.COM.", allow_insecure=True, resolver=resolver
    )

    assert [e.url for e in endpoints] == [
        "https://cal.example.com/caldav/",
        "https://backup.example.com:8443/caldav/",
    ]
    assert resolver.queries == [("SRV", tls_qname), ("TXT", tls_qname)]


async def test_discover_srv_endpoints_defaults_to_well_known_when_txt_absent() -> None:
    tls_qname = f"{CALDAVS_SRV_SERVICE}.example.com"
    resolver = _FakeResolver(
        srv={tls_qname: [SrvRecord(0, 1, 443, "cal.example.com.")]}
    )

    endpoints = await discover_srv_endpoints("example.com", resolver=resolver)

    assert endpoints == [
        SrvEndpoint("https", "cal.example.com", 443, WELL_KNOWN_CALDAV, 0, 1)
    ]
    assert endpoints[0].url == f"https://cal.example.com{WELL_KNOWN_CALDAV}"


async def test_discover_srv_endpoints_does_not_fallback_to_http_by_default() -> None:
    tls_qname = f"{CALDAVS_SRV_SERVICE}.example.com"
    resolver = _FakeResolver(
        srv={
            f"{CALDAV_SRV_SERVICE}.example.com": [
                SrvRecord(0, 1, 80, "cal.example.com.")
            ]
        }
    )

    endpoints = await discover_srv_endpoints("example.com", resolver=resolver)

    assert endpoints == []
    assert resolver.queries == [("SRV", tls_qname)]


async def test_discover_srv_endpoints_falls_back_to_http_when_allowed() -> None:
    tls_qname = f"{CALDAVS_SRV_SERVICE}.example.com"
    http_qname = f"{CALDAV_SRV_SERVICE}.example.com"
    resolver = _FakeResolver(
        srv={
            tls_qname: [SrvRecord(0, 0, 0, ".")],
            http_qname: [SrvRecord(0, 1, 8080, "cal.example.com.")],
        },
        txt={http_qname: [b"path=/dav"]},
    )

    endpoints = await discover_srv_endpoints(
        "example.com", allow_insecure=True, resolver=resolver
    )

    assert [e.url for e in endpoints] == ["http://cal.example.com:8080/dav"]
    assert resolver.queries == [
        ("SRV", tls_qname),
        ("SRV", http_qname),
        ("TXT", http_qname),
    ]


async def test_discover_srv_endpoints_propagates_tls_resolver_error() -> None:
    tls_qname = f"{CALDAVS_SRV_SERVICE}.example.com"
    resolver = _FakeResolver(
        srv={
            tls_qname: TimeoutError("dns timeout"),
            f"{CALDAV_SRV_SERVICE}.example.com": [
                SrvRecord(0, 1, 80, "cal.example.com.")
            ],
        }
    )

    with pytest.raises(TimeoutError, match="dns timeout"):
        await discover_srv_endpoints(
            "example.com", allow_insecure=True, resolver=resolver
        )
    assert resolver.queries == [("SRV", tls_qname)]


async def test_discover_srv_endpoints_propagates_txt_resolver_error() -> None:
    tls_qname = f"{CALDAVS_SRV_SERVICE}.example.com"
    resolver = _FakeResolver(
        srv={
            tls_qname: [SrvRecord(0, 1, 443, "cal.example.com.")],
            f"{CALDAV_SRV_SERVICE}.example.com": [
                SrvRecord(0, 1, 80, "cal.example.com.")
            ],
        },
        txt={tls_qname: TimeoutError("txt timeout")},
    )

    with pytest.raises(TimeoutError, match="txt timeout"):
        await discover_srv_endpoints(
            "example.com", allow_insecure=True, resolver=resolver
        )
    assert resolver.queries == [("SRV", tls_qname), ("TXT", tls_qname)]


async def test_discover_srv_endpoints_does_not_downgrade_on_malformed_tls_rrset() -> (
    None
):
    tls_qname = f"{CALDAVS_SRV_SERVICE}.example.com"
    resolver = _FakeResolver(
        srv={
            tls_qname: [SrvRecord(0, 1, 0, "bad.example.com.")],
            f"{CALDAV_SRV_SERVICE}.example.com": [
                SrvRecord(0, 1, 80, "cal.example.com.")
            ],
        }
    )

    endpoints = await discover_srv_endpoints(
        "example.com", allow_insecure=True, resolver=resolver
    )

    assert endpoints == []
    assert resolver.queries == [("SRV", tls_qname)]


@pytest.mark.parametrize(
    ("domain", "match"),
    [
        ("https://example.com", "Invalid DNS domain"),
        # 240 chars passes hostname max (253) but "_caldavs._tcp." (14 chars) pushes qname to 254.
        (f"{'a' * 60}.{'b' * 60}.{'c' * 60}.{'d' * 53}.com", "too long"),
    ],
)
async def test_discover_srv_endpoints_validates_domain_before_loading_dnspython(
    domain: str, match: str
) -> None:
    with patch.dict(sys.modules, {"dns.asyncresolver": None, "dns.resolver": None}):
        with pytest.raises(ValueError, match=match):
            await discover_srv_endpoints(domain)


async def test_discover_srv_endpoints_missing_dnspython_raises_clear_error() -> None:
    with patch.dict(sys.modules, {"dns.asyncresolver": None, "dns.resolver": None}):
        with pytest.raises(ImportError, match=r"icaldav\[dns\]"):
            await discover_srv_endpoints("example.com")


async def test_dnspython_resolver_maps_srv_txt_and_preserves_chunks() -> None:
    recorded: list[tuple[str, str]] = []
    responses: dict[tuple[str, str], object] = {
        ("_caldavs._tcp.example.com.", "SRV"): [
            _FakeSrvRdata(10, 20, 443, _FakeDnsName("cal.example.com."))
        ],
        ("_caldavs._tcp.example.com.", "TXT"): [
            _FakeTxtRdata((b"txtvers=1", b"path=/caldav")),
            _FakeTxtRdata((b"note=extra",)),
        ],
    }
    with patch.dict(sys.modules, _make_fake_dns_modules(responses, recorded)):
        resolver = _DnspythonResolver()
        srv = await resolver.resolve_srv("_caldavs._tcp.example.com")
        txt = await resolver.resolve_txt("_caldavs._tcp.example.com.")

    assert srv == [SrvRecord(10, 20, 443, "cal.example.com.")]
    assert txt == [b"txtvers=1", b"path=/caldav", b"note=extra"]
    assert recorded == [
        ("_caldavs._tcp.example.com.", "SRV"),
        ("_caldavs._tcp.example.com.", "TXT"),
    ]


@pytest.mark.parametrize("exc", [_FakeNXDOMAIN(), _FakeNoAnswer()])
async def test_dnspython_resolver_srv_returns_empty_on_not_found(
    exc: Exception,
) -> None:
    recorded: list[tuple[str, str]] = []
    qname = "_caldav._tcp.example.com"
    with patch.dict(
        sys.modules, _make_fake_dns_modules({(f"{qname}.", "SRV"): exc}, recorded)
    ):
        assert await _DnspythonResolver().resolve_srv(qname) == []
    assert recorded == [(f"{qname}.", "SRV")]


@pytest.mark.parametrize("exc", [_FakeNXDOMAIN(), _FakeNoAnswer()])
async def test_dnspython_resolver_txt_returns_empty_on_not_found(
    exc: Exception,
) -> None:
    recorded: list[tuple[str, str]] = []
    qname = "_caldav._tcp.example.com"
    with patch.dict(
        sys.modules, _make_fake_dns_modules({(f"{qname}.", "TXT"): exc}, recorded)
    ):
        assert await _DnspythonResolver().resolve_txt(qname) == []
    assert recorded == [(f"{qname}.", "TXT")]


async def test_dnspython_resolver_propagates_unexpected_errors() -> None:
    recorded: list[tuple[str, str]] = []
    with patch.dict(
        sys.modules,
        _make_fake_dns_modules(
            {("_caldavs._tcp.broken.example.", "SRV"): RuntimeError("servfail")},
            recorded,
        ),
    ):
        with pytest.raises(RuntimeError, match="servfail"):
            await _DnspythonResolver().resolve_srv("_caldavs._tcp.broken.example")
