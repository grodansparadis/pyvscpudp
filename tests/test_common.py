"""Tests for the shared event, GUID, timestamp and filter helpers."""

import calendar

import pytest
import vscp

from vscpudp import _common


def test_parse_guid_forms():
    full = "FF:FF:FF:FF:FF:FF:FF:FE:00:26:55:CA:00:06:00:01"
    assert _common.format_guid(_common.parse_guid(full)) == full
    assert _common.parse_guid("::") == b"\xff" * 16
    assert _common.parse_guid("::01:02") == b"\xff" * 14 + b"\x01\x02"
    assert _common.parse_guid("-") == bytes(16)
    assert _common.parse_guid("") == bytes(16)
    assert _common.parse_guid("00112233-4455-6677-8899-aabbccddeeff") == bytes.fromhex(
        "00112233445566778899aabbccddeeff")
    with pytest.raises(ValueError):
        _common.parse_guid("FF:FF")


def test_new_event_from_ns_keeps_microseconds():
    ns = 1767000000123456789
    ev = _common.new_event(head=0x60 | 0x0100, vscp_class=10, vscp_type=6, data=[1, 2, 3],
                           timestamp_ns=ns)
    assert isinstance(ev, vscp.vscpEventEx)
    assert ev.head == 0x60  # frame version bits cleared, the date fields hold the time
    assert (ev.year, ev.month, ev.day) == (2025, 12, 29)
    assert ev.timestamp == 123456
    assert _common.event_timestamp_ns(ev) == 1767000000123456000
    assert _common.event_data(ev) == b"\x01\x02\x03"


def test_event_timestamp_from_date_fields():
    ev = vscp.vscpEventEx()
    ev.year, ev.month, ev.day, ev.hour, ev.minute, ev.second = 2026, 12, 28, 12, 0, 1
    ev.timestamp = 500
    expected = calendar.timegm((2026, 12, 28, 12, 0, 1, 0, 0, 0)) * 10**9 + 500000
    assert _common.event_timestamp_ns(ev) == expected


def test_event_timestamp_ns_field_when_frame_version_1():
    ev = vscp.vscpEventEx()
    if not hasattr(ev, "timestamp_ns"):
        pytest.skip("pyvscp without timestamp_ns")
    ev.head = 0x0100
    ev.timestamp_ns = 1767000000123456789
    assert _common.event_timestamp_ns(ev) == 1767000000123456789


def test_filter_like_vscp_doLevel2Filter():
    ev = _common.new_event(head=0x60, vscp_class=10, vscp_type=6,
                           guid="FF:FF:FF:FF:FF:FF:FF:FE:00:26:55:CA:00:06:00:01")
    assert _common.filter_matches(None, ev)
    assert _common.filter_matches(_common.make_filter(), ev)
    assert _common.filter_matches(_common.make_filter({"class-filter": 10, "class-mask": 0xFFFF}), ev)
    assert not _common.filter_matches(_common.make_filter({"class-filter": 20, "class-mask": 0xFFFF}), ev)
    assert not _common.filter_matches(_common.make_filter(filter_type=7, mask_type=0xFFFF), ev)
    # priority 3 is head bits 5-7
    assert _common.filter_matches(_common.make_filter(filter_priority=3, mask_priority=7), ev)
    assert not _common.filter_matches(_common.make_filter(filter_priority=2, mask_priority=7), ev)
    guid_mask = {"guid-filter": "FF:FF:FF:FF:FF:FF:FF:FE:00:26:55:CA:00:06:00:02",
                 "guid-mask": "00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:FF"}
    assert not _common.filter_matches(_common.make_filter(guid_mask), ev)
    with pytest.raises(ValueError):
        _common.make_filter({"no-such-setting": 1})
