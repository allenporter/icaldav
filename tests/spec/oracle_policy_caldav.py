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


class TzrefDefaultResponseMode(StrEnum):
    """RFC 7809 §3.1.3: VTIMEZONE inclusion when CalDAV-Timezones header is absent.

    - `INCLUDE_BY_DEFAULT`: Return stored standard VTIMEZONE components unless
      the client explicitly sends `CalDAV-Timezones: F`.
    - `MAY_OMIT_STANDARD`: Server may omit standard IANA VTIMEZONE components
      even when the `CalDAV-Timezones` header is absent.
    """

    INCLUDE_BY_DEFAULT = "INCLUDE_BY_DEFAULT"
    MAY_OMIT_STANDARD = "MAY_OMIT_STANDARD"


class TzrefUnknownTimezoneWriteMode(StrEnum):
    """RFC 7809 §3.1.4: handling non-standard TZIDs supplied with a VTIMEZONE on write.

    - `PRESERVE_SUPPLIED`: Accept and preserve client-supplied non-standard
      VTIMEZONE definitions (Option 1 of RFC 7809 §3.1.4).
    - `REJECT_UNKNOWN`: Reject unknown/non-standard time zones with 403/409/412
      and `<CALDAV:valid-timezone/>` (Option 2 of RFC 7809 §3.1.4).
    """

    PRESERVE_SUPPLIED = "PRESERVE_SUPPLIED"
    REJECT_UNKNOWN = "REJECT_UNKNOWN"


class CalPropAllpropMode(StrEnum):
    """RFC 4791 §5.2.1–§5.2.5 & §7.5.1 (SHOULD NOT): CalDAV live properties in bare `DAV:allprop`.

    RFC 4791 §5.2.1–§5.2.5 and §7.5.1 state that `CALDAV:calendar-description`,
    `CALDAV:calendar-timezone`, `CALDAV:supported-calendar-component-set`,
    `CALDAV:supported-calendar-data`, `CALDAV:max-resource-size`, and
    `CALDAV:supported-collation-set` (on calendar collections and calendar object
    resources) SHOULD NOT be returned by a bare `PROPFIND DAV:allprop` request.
    - `EXCLUDE`: Bare `PROPFIND DAV:allprop` MUST omit these CalDAV properties.
    - `MAY_INCLUDE`: Bare `PROPFIND DAV:allprop` may include these CalDAV properties.
    """

    EXCLUDE = "EXCLUDE"
    MAY_INCLUDE = "MAY_INCLUDE"


class CalendarDescriptionProtectionMode(StrEnum):
    """RFC 4791 §5.2.1 (MAY): whether `CALDAV:calendar-description` may be protected.

    RFC 4791 §5.2.1 states that if defined, `CALDAV:calendar-description` MAY be protected.
    - `WRITABLE`: `PROPPATCH` set/remove of `CALDAV:calendar-description` MUST succeed (`200`).
    - `MAY_BE_PROTECTED`: `PROPPATCH` may succeed (`200`) or reject modification with
      `403` and `<DAV:cannot-modify-protected-property/>`.
    """

    WRITABLE = "WRITABLE"
    MAY_BE_PROTECTED = "MAY_BE_PROTECTED"


class CalendarHomeSetAllpropMode(StrEnum):
    """RFC 4791 §6.2.1 (SHOULD NOT): whether bare `PROPFIND DAV:allprop` omits `CALDAV:calendar-home-set`.

    - `EXCLUDE`: Bare `PROPFIND DAV:allprop` MUST omit `CALDAV:calendar-home-set`.
    - `MAY_INCLUDE`: Bare `PROPFIND DAV:allprop` may include `CALDAV:calendar-home-set`.
    """

    EXCLUDE = "EXCLUDE"
    MAY_INCLUDE = "MAY_INCLUDE"


class FreeBusyCoalesceMode(StrEnum):
    """RFC 4791 §7.10 (SHOULD / SHOULD NOT): coalescing same-FBTYPE busy periods.

    - `COALESCE`: Overlapping, adjacent, or duplicate busy periods of the same
      `FBTYPE` MUST be coalesced into minimal disjoint intervals.
    - `MAY_NOT_COALESCE`: Permits uncoalesced or duplicate same-`FBTYPE` periods
      as long as the merged union of busy intervals per `FBTYPE` matches.
    """

    COALESCE = "COALESCE"
    MAY_NOT_COALESCE = "MAY_NOT_COALESCE"
