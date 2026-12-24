"""Normative compliance test suite for RFC 6578 (WebDAV Collection Synchronization)."""

from tests.compliance.conftest import ComplianceHarness

SAMPLE_EVENT = (
    "BEGIN:VCALENDAR\r\n"
    "VERSION:2.0\r\n"
    "PRODID:-//Example Corp.//EN\r\n"
    "BEGIN:VEVENT\r\n"
    "UID:sync-event-1\r\n"
    "SUMMARY:Sync Test Event\r\n"
    "END:VEVENT\r\n"
    "END:VCALENDAR"
)


async def test_rfc6578_sync_collection_lifecycle(harness: ComplianceHarness) -> None:
    """RFC 6578 §3.1 & §3.2: Full sync-collection lifecycle with initial sync, delta updates, and tombstones."""
    await harness.test_client.request("MKCALENDAR", "/sync-test")
    cal_url = f"{harness.base_url}sync-test"

    # 1. Initial sync on empty collection
    page0 = await harness.client.sync_collection(cal_url, sync_token="")
    assert len(page0.resources) == 0
    assert page0.sync_token is not None

    # 2. Add resource
    await harness.client.put_resource(f"{cal_url}/event1.ics", SAMPLE_EVENT)

    # 3. Delta sync since token0 returns event1
    page1 = await harness.client.sync_collection(cal_url, sync_token=page0.sync_token)
    assert len(page1.resources) == 1
    assert page1.resources[0].href == "/sync-test/event1.ics"
    assert page1.sync_token is not None

    # 4. Sync with token1 returns 0 updates (converged)
    page_converged = await harness.client.sync_collection(
        cal_url, sync_token=page1.sync_token
    )
    assert len(page_converged.resources) == 0

    # 5. Delete event1
    del_resp = await harness.test_client.delete("/sync-test/event1.ics")
    assert del_resp.status == 204

    # 6. Raw REPORT request verifies 404 tombstone XML response
    report_body = f"""<?xml version="1.0" encoding="utf-8" ?>
<D:sync-collection xmlns:D="DAV:">
  <D:sync-token>{page1.sync_token}</D:sync-token>
  <D:sync-level>1</D:sync-level>
  <D:prop><D:getetag/></D:prop>
</D:sync-collection>"""
    resp = await harness.test_client.request(
        "REPORT",
        "/sync-test",
        data=report_body,
        headers={"Content-Type": "application/xml"},
    )
    assert resp.status == 207
    xml_text = await resp.text()
    assert "HTTP/1.1 404 Not Found" in xml_text
    assert "/sync-test/event1.ics" in xml_text
    assert "sync-token>" in xml_text


async def test_rfc6578_sync_token_property(harness: ComplianceHarness) -> None:
    """RFC 6578 §6.1: Collection PROPFIND advertises DAV:sync-token property."""
    await harness.test_client.request("MKCALENDAR", "/token-prop-test")
    cal_url = f"{harness.base_url}token-prop-test"

    items = await harness.client.propfind(f"{cal_url}/", depth=0, props=["sync-token"])
    assert len(items) == 1


async def test_rfc6578_multipage_sync_pagination(harness: ComplianceHarness) -> None:
    """RFC 6578 §3.7: Multi-page sync token iteration and client auto-pagination."""
    await harness.test_client.request("MKCALENDAR", "/multipage-sync")
    cal_url = f"{harness.base_url}multipage-sync"

    # 1. Put 5 resources
    for i in range(1, 6):
        body = (
            f"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\n"
            f"UID:multi-{i}\r\nSUMMARY:Event {i}\r\nEND:VEVENT\r\nEND:VCALENDAR"
        )
        await harness.client.put_resource(f"{cal_url}/event{i}.ics", body)

    # 2. Step-by-step multi-page pagination using intermediate sync tokens
    page_p1 = await harness.client.sync_collection(
        cal_url, sync_token="", limit=2, auto_paginate=False
    )
    assert len(page_p1.resources) == 2
    assert page_p1.has_more is True
    assert page_p1.sync_token is not None

    page_p2 = await harness.client.sync_collection(
        cal_url, sync_token=page_p1.sync_token, limit=2, auto_paginate=False
    )
    assert len(page_p2.resources) == 2
    assert page_p2.has_more is True
    assert page_p2.sync_token is not None
    assert page_p2.sync_token != page_p1.sync_token

    page_p3 = await harness.client.sync_collection(
        cal_url, sync_token=page_p2.sync_token, limit=2, auto_paginate=False
    )
    assert len(page_p3.resources) == 1
    assert page_p3.has_more is False
    assert page_p3.sync_token is not None

    all_manual_hrefs = [
        r.href for r in page_p1.resources + page_p2.resources + page_p3.resources
    ]
    assert len(all_manual_hrefs) == 5

    # 3. Verify client auto_paginate=True collects all 5 items in one call
    page_auto = await harness.client.sync_collection(
        cal_url, sync_token="", limit=2, auto_paginate=True
    )
    assert len(page_auto.resources) == 5
    assert page_auto.deleted_hrefs == []
    assert page_auto.sync_token == page_p3.sync_token
    assert page_auto.has_more is False

    # 4. Modify event1, delete event2, and add event6
    await harness.client.put_resource(
        f"{cal_url}/event1.ics",
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:multi-1\r\nSUMMARY:Updated 1\r\nEND:VEVENT\r\nEND:VCALENDAR",
    )
    await harness.client.delete_resource(f"{cal_url}/event2.ics")
    await harness.client.put_resource(
        f"{cal_url}/event6.ics",
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:multi-6\r\nSUMMARY:Event 6\r\nEND:VEVENT\r\nEND:VCALENDAR",
    )

    # 5. Delta sync with auto_paginate=True and limit=1
    page_delta = await harness.client.sync_collection(
        cal_url, sync_token=page_auto.sync_token, limit=1, auto_paginate=True
    )
    delta_hrefs = [r.href for r in page_delta.resources]
    assert "/multipage-sync/event1.ics" in delta_hrefs
    assert "/multipage-sync/event6.ics" in delta_hrefs
    assert page_delta.deleted_hrefs == ["/multipage-sync/event2.ics"]
    assert page_delta.sync_token is not None
    assert page_delta.sync_token != page_auto.sync_token
