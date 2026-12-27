"""Clean-room RFC 4791 CalDAV policy modes."""

from __future__ import annotations

from enum import StrEnum


class NonStandardFilterSupportMode(StrEnum):
    """RFC 4791 §7.7: handling non-standard (X-*) names in CALDAV:filter.

    Standard iCalendar components, properties, and parameters MUST be evaluated
    (RFC 4791 §7.8). For non-standard names, servers MAY either:
    - `REJECT_UNSUPPORTED`: fail with 403/409 + `<D:error><C:supported-filter/>`.
    - `EVALUATE`: evaluate the non-standard filter target strictly.
    """

    REJECT_UNSUPPORTED = "REJECT_UNSUPPORTED"
    EVALUATE = "EVALUATE"


class ExpandValueDateMode(StrEnum):
    """RFC 4791 §9.6.5: handling `VALUE=DATE` properties during `<CALDAV:expand>`.

    RFC 4791 §9.6.5 requires converting "Date and local time with reference to time
    zone information" (RFC 2445 §4.3.5 Form #3) to UTC `DATE-TIME` and stripping
    `VTIMEZONE` components, but is silent on pure `VALUE=DATE` all-day values.
    - `PRESERVE_VALUE_DATE`: Keep `VALUE=DATE` values as `YYYYMMDD` with `VALUE=DATE`
      parameter (while converting zoned/floating `DATE-TIME` values to UTC).
    - `CONVERT_TO_UTC`: Convert `VALUE=DATE` values to UTC `DATE-TIME` and strip
      `VALUE=DATE`.
    """

    PRESERVE_VALUE_DATE = "PRESERVE_VALUE_DATE"
    CONVERT_TO_UTC = "CONVERT_TO_UTC"
