"""Windows event-log and mock event analysis."""

from __future__ import annotations

import json
import logging
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, ClassVar, Protocol, runtime_checkable

from integrity_monitor.utils.platform import is_windows

LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True)
class EventRecord:
    """A normalized security-relevant event."""

    event_id: int
    source: str
    channel: str
    computer: str
    timestamp: str | None = None
    user: str | None = None
    message: str = ""
    data: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class EventFinding:
    """A finding produced from event analysis."""

    rule_id: str
    severity: str
    title: str
    description: str
    event: EventRecord
    evidence: dict[str, Any] = field(default_factory=dict)


class EventProvider(Protocol):
    """Protocol for event providers."""

    def events(self) -> list[EventRecord]:
        """Return normalized events."""


@runtime_checkable
class StatefulEventProvider(Protocol):
    """An event provider that keeps its read position between runs."""

    def saved_state(self, name: str) -> object:
        """Return a value another component stored with the read position."""

    def commit(self, extras: dict[str, Any] | None = None) -> None:
        """Persist the read position, plus ``extras``, once events are handled."""


class Win32EventLike(Protocol):
    """Subset of pywin32 event attributes used by the provider."""

    EventID: int
    StringInserts: Sequence[object] | None
    SourceName: object
    ComputerName: object
    TimeGenerated: object
    RecordNumber: int


class Win32EventLogReader(Protocol):
    """Subset of the pywin32 ``win32evtlog`` module used to read a log."""

    def ReadEventLog(self, handle: object, flags: int, offset: int) -> Sequence[Win32EventLike]:
        """Return the next batch of events, or an empty batch at the end."""


class JsonEventProvider:
    """Load normalized events from a JSON fixture or export."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def events(self) -> list[EventRecord]:
        """Return events from a JSON file."""

        payload = json.loads(self.path.read_text(encoding="utf-8"))
        if not isinstance(payload, list):
            raise ValueError("Event JSON must contain a list")
        return [self.record_from_dict(dict(item)) for item in payload]

    @staticmethod
    def record_from_dict(item: dict[str, Any]) -> EventRecord:
        return EventRecord(
            event_id=int(item["event_id"]),
            source=str(item.get("source", "")),
            channel=str(item.get("channel", "")),
            computer=str(item.get("computer", "")),
            timestamp=None if item.get("timestamp") is None else str(item.get("timestamp")),
            user=None if item.get("user") is None else str(item.get("user")),
            message=str(item.get("message", "")),
            data=dict(item.get("data", {})),
        )


class WindowsEventProvider:
    """Read new Windows events through pywin32 when available.

    The provider keeps a bookmark per channel: the newest record number it has
    returned. The first read of a channel returns at most ``limit_per_channel``
    recent events. Every later read returns the events newer than the bookmark,
    so events are neither skipped between polls nor returned twice.

    Bookmarks live in memory. Pass ``state_path`` to persist them, which is
    required for gap-free coverage when each poll is a separate process.
    Reading never writes the file: call ``commit`` once the returned events
    have been handled (their alerts delivered). A run that stops before
    committing reads the same events again next time instead of losing them.

    Only classic logs (Security, System, Application, and other names without
    a ``/``) are supported. Channels such as
    ``Microsoft-Windows-PowerShell/Operational`` need the newer Evt API; the
    legacy API would silently open the Application log instead, so they are
    skipped with a warning.
    """

    DEFAULT_CHANNELS: ClassVar[tuple[str, ...]] = ("Security", "System")

    def __init__(
        self,
        channels: list[str] | None = None,
        *,
        limit_per_channel: int = 200,
        max_backlog_per_channel: int = 20000,
        state_path: str | Path | None = None,
    ) -> None:
        """Initialize the provider.

        Args:
            channels: Classic event logs to read.
            limit_per_channel: Events returned by the first read of a channel.
            max_backlog_per_channel: Upper bound on events returned by a
                catch-up read. Older unread events are dropped with a warning.
            state_path: Optional JSON file used to persist bookmarks.
        """

        self.channels = channels or list(self.DEFAULT_CHANNELS)
        self.limit_per_channel = limit_per_channel
        self.max_backlog_per_channel = max_backlog_per_channel
        self.state_path = None if state_path is None else Path(state_path)
        # Values other components keep in the same state file.
        self._extras: dict[str, Any] = {}
        self._bookmarks: dict[str, int] = self._load_bookmarks()

    def saved_state(self, name: str) -> object:
        """Return a value another component stored with the bookmarks."""

        return self._extras.get(name)

    def commit(self, extras: dict[str, Any] | None = None) -> None:
        """Persist the bookmarks of every event returned so far.

        ``extras`` are stored in the same file and returned by ``saved_state``
        in the next process. Without a ``state_path`` this does nothing.
        """

        if extras:
            self._extras.update(extras)
        self._save_bookmarks()

    def events(self) -> list[EventRecord]:
        """Return Windows events that have not been returned before.

        On non-Windows platforms the provider returns an empty list so the
        development and CI workflow remains portable.
        """

        if not is_windows():
            return []
        try:
            import win32evtlog
        except ImportError:
            LOGGER.warning("pywin32_not_available_for_event_collection")
            return []

        records: list[EventRecord] = []
        flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
        for channel in self.channels:
            if "/" in channel:
                LOGGER.warning("event_channel_not_supported", extra={"channel": channel})
                continue
            handle = win32evtlog.OpenEventLog(None, channel)
            try:
                records.extend(self._read_new_events(win32evtlog, handle, flags, channel))
            finally:
                win32evtlog.CloseEventLog(handle)
        return records

    def _read_new_events(
        self,
        win32evtlog: Win32EventLogReader,
        handle: object,
        flags: int,
        channel: str,
    ) -> list[EventRecord]:
        """Read backwards from the newest event until the bookmark is reached."""

        previous = self._bookmarks.get(channel)
        bookmark = previous
        limit = self.limit_per_channel if bookmark is None else self.max_backlog_per_channel
        collected: list[EventRecord] = []
        newest: int | None = None
        oldest: int | None = None
        reached_bookmark = False
        truncated = False

        while not (reached_bookmark or truncated):
            batch = win32evtlog.ReadEventLog(handle, flags, 0)
            if not batch:
                break
            for event in batch:
                record_number = int(event.RecordNumber)
                if newest is None:
                    newest = record_number
                    if bookmark is not None and record_number < bookmark:
                        # Record numbers went backwards: the log was cleared or
                        # replaced, so everything in it is new.
                        LOGGER.warning(
                            "event_log_reset_detected",
                            extra={
                                "channel": channel,
                                "bookmark": bookmark,
                                "newest_record": record_number,
                            },
                        )
                        bookmark = None
                        limit = self.max_backlog_per_channel
                if bookmark is not None and record_number <= bookmark:
                    reached_bookmark = True
                    break
                if len(collected) >= limit:
                    truncated = True
                    break
                collected.append(self._from_win32_event(channel, event))
                oldest = record_number

        if bookmark is not None and oldest is not None and not reached_bookmark:
            missed = oldest - bookmark - 1
            if missed > 0:
                # Either the backlog cap was hit or the log wrapped past the
                # bookmark. Say so: a silent gap would read as "nothing happened".
                LOGGER.warning(
                    "event_log_gap",
                    extra={
                        "channel": channel,
                        "missed_events": missed,
                        "reason": "backlog_limit" if truncated else "log_overwritten",
                    },
                )
        if newest is not None:
            self._bookmarks[channel] = newest
        collected.reverse()
        return collected

    def _load_bookmarks(self) -> dict[str, int]:
        if self.state_path is None or not self.state_path.exists():
            return {}
        try:
            payload = dict(json.loads(self.state_path.read_text(encoding="utf-8")))
            bookmarks = {str(name): int(value) for name, value in dict(payload["channels"]).items()}
            self._extras = {
                str(key): value
                for key, value in payload.items()
                if key not in {"schema_version", "channels"}
            }
            return bookmarks
        except (OSError, ValueError, KeyError, TypeError) as exc:
            # Start again from the recent-events window rather than trusting a
            # damaged bookmark.
            LOGGER.warning(
                "event_state_unreadable",
                extra={"path": str(self.state_path), "error": str(exc)},
            )
            return {}

    def _save_bookmarks(self) -> None:
        if self.state_path is None:
            return
        payload = json.dumps(
            {**self._extras, "schema_version": 1, "channels": self._bookmarks},
            sort_keys=True,
            default=str,
        )
        temporary = self.state_path.with_suffix(self.state_path.suffix + ".tmp")
        try:
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            temporary.write_text(payload, encoding="utf-8")
            temporary.replace(self.state_path)
        except OSError as exc:
            LOGGER.warning(
                "event_state_not_saved",
                extra={"path": str(self.state_path), "error": str(exc)},
            )

    @staticmethod
    def _from_win32_event(channel: str, event: Win32EventLike) -> EventRecord:
        event_id = int(event.EventID) & 0xFFFF
        strings = [str(item) for item in (event.StringInserts or [])]
        return EventRecord(
            event_id=event_id,
            source=str(event.SourceName),
            channel=channel,
            computer=str(event.ComputerName),
            timestamp=str(event.TimeGenerated),
            user=None,
            message=" | ".join(strings),
            data={"strings": strings, "record_number": int(event.RecordNumber)},
        )


class EventAnalyzer:
    """Analyze Windows events relevant to venue billing security."""

    LOGIN_SUCCESS = 4624
    LOGIN_FAILURE = 4625
    PROCESS_CREATE = 4688
    SERVICE_INSTALL = 4697
    REGISTRY_MODIFY = 4657
    LOG_CLEARED = 1102
    SERVICE_EVENTS: ClassVar[frozenset[int]] = frozenset({7034, 7035, 7036, 7040, 7045})
    MAX_REMEMBERED_FAILED_LOGONS = 10000
    _FAILED_LOGON_STATE = "recent_failed_logons"

    def __init__(
        self,
        provider: EventProvider | None = None,
        *,
        critical_keywords: set[str] | None = None,
        suspicious_processes: set[str] | None = None,
        failed_login_burst_threshold: int = 5,
        failed_login_burst_window_minutes: int = 10,
    ) -> None:
        """Initialize the analyzer."""

        self.provider = provider or WindowsEventProvider()
        self.failed_login_burst_threshold = failed_login_burst_threshold
        self.failed_login_burst_window = timedelta(minutes=failed_login_burst_window_minutes)
        # Failed logons seen in earlier polls, keyed by event identity, so a
        # burst that straddles two polls is still counted as one burst. A
        # stateful provider carries them over to the next process as well.
        self._recent_failed_logons: dict[tuple[str, str, int], EventRecord] = (
            self._restore_failed_logons()
        )
        self.critical_keywords = {
            item.lower()
            for item in (
                critical_keywords
                or {
                    "billing",
                    "cashier",
                    "client agent",
                    "restore",
                    "rollback",
                    "watchdog",
                    "wazuh",
                    "sysmon",
                }
            )
        }
        self.suspicious_processes = {
            item.lower()
            for item in (
                suspicious_processes
                or {
                    "taskkill.exe",
                    "sc.exe",
                    "reg.exe",
                    "powershell.exe",
                    "pwsh.exe",
                    "wmic.exe",
                }
            )
        }

    def analyze(self) -> list[EventFinding]:
        """Analyze provider events and return findings."""

        events = self.provider.events()
        findings: list[EventFinding] = []
        for event in events:
            findings.extend(self._analyze_event(event))
        candidates, active_groups = self._failed_login_candidates(events)
        findings.extend(self._detect_failed_login_bursts(candidates, active_groups=active_groups))
        return findings

    def commit(self) -> None:
        """Persist the read position and recent failed logons.

        Call this once the findings of ``analyze`` have been delivered. With a
        provider that keeps no state between runs this does nothing.
        """

        if isinstance(self.provider, StatefulEventProvider):
            self.provider.commit(
                {
                    self._FAILED_LOGON_STATE: [
                        asdict(event) for event in self._recent_failed_logons.values()
                    ]
                }
            )

    def _restore_failed_logons(self) -> dict[tuple[str, str, int], EventRecord]:
        """Reload failed logons that an earlier run remembered."""

        if not isinstance(self.provider, StatefulEventProvider):
            return {}
        saved = self.provider.saved_state(self._FAILED_LOGON_STATE)
        if not isinstance(saved, list):
            return {}
        restored: dict[tuple[str, str, int], EventRecord] = {}
        for item in saved:
            try:
                event = JsonEventProvider.record_from_dict(dict(item))
            except (KeyError, TypeError, ValueError):
                LOGGER.warning("event_state_entry_ignored", extra={"entry": str(item)[:200]})
                continue
            identity = self._event_identity(event)
            if identity is not None and self._parse_timestamp(event.timestamp) is not None:
                restored[identity] = event
        return restored

    def _analyze_event(self, event: EventRecord) -> list[EventFinding]:
        checks = [
            self._detect_failed_login_observed,
            self._detect_suspicious_process_creation,
            self._detect_service_install_or_change,
            self._detect_registry_modification,
            self._detect_log_clearing,
        ]
        findings: list[EventFinding] = []
        for check in checks:
            finding = check(event)
            if finding is not None:
                findings.append(finding)
        return findings

    def _detect_failed_login_observed(self, event: EventRecord) -> EventFinding | None:
        if event.event_id != self.LOGIN_FAILURE:
            return None
        return EventFinding(
            rule_id="event.failed_logon",
            severity="low",
            title="Failed logon observed",
            description="A failed logon event was observed and should be correlated for bursts.",
            event=event,
            evidence={"user": event.user, "data": event.data},
        )

    def _failed_login_candidates(
        self, events: list[EventRecord]
    ) -> tuple[list[EventRecord], set[tuple[str, str, str]]]:
        """Merge new failed logons with recent ones from earlier polls.

        Returns the events to evaluate for bursts and the groups that received
        a new failed logon in this poll. Only those groups are evaluated, so a
        burst is not reported again on every poll while it stays in memory.

        Events are remembered only when they carry a record number and a
        parseable timestamp. Without a record number a repeated read of the
        same source cannot be told apart from new events.
        """

        untracked: list[EventRecord] = []
        active_groups: set[tuple[str, str, str]] = set()
        for event in events:
            if event.event_id != self.LOGIN_FAILURE:
                continue
            identity = self._event_identity(event)
            if identity is None or self._parse_timestamp(event.timestamp) is None:
                untracked.append(event)
                active_groups.add(self._failed_login_group_key(event))
                continue
            if identity in self._recent_failed_logons:
                continue
            self._recent_failed_logons[identity] = event
            active_groups.add(self._failed_login_group_key(event))
        self._prune_recent_failed_logons()
        return [*self._recent_failed_logons.values(), *untracked], active_groups

    def _prune_recent_failed_logons(self) -> None:
        """Forget failed logons that can no longer be part of a burst."""

        timed = [
            (self._parse_timestamp(event.timestamp) or datetime.min, identity)
            for identity, event in self._recent_failed_logons.items()
        ]
        if not timed:
            return
        timed.sort()
        cutoff = timed[-1][0] - self.failed_login_burst_window
        overflow = max(0, len(timed) - self.MAX_REMEMBERED_FAILED_LOGONS)
        for position, (timestamp, identity) in enumerate(timed):
            if timestamp < cutoff or position < overflow:
                del self._recent_failed_logons[identity]

    @staticmethod
    def _event_identity(event: EventRecord) -> tuple[str, str, int] | None:
        """Return a stable identity for an event read from a Windows log."""

        record_number = event.data.get("record_number")
        if isinstance(record_number, bool) or not isinstance(record_number, int):
            return None
        return (event.channel, event.computer, record_number)

    def _detect_failed_login_bursts(
        self,
        events: list[EventRecord],
        *,
        active_groups: set[tuple[str, str, str]] | None = None,
    ) -> list[EventFinding]:
        """Detect repeated failed logons by host, user, and source address.

        When ``active_groups`` is given, only those groups are evaluated.
        """

        grouped: dict[tuple[str, str, str], list[tuple[datetime | None, int, EventRecord]]] = {}
        for index, event in enumerate(events):
            if event.event_id != self.LOGIN_FAILURE:
                continue
            key = self._failed_login_group_key(event)
            if active_groups is not None and key not in active_groups:
                continue
            grouped.setdefault(key, []).append(
                (self._parse_timestamp(event.timestamp), index, event)
            )

        findings: list[EventFinding] = []
        for key, group in grouped.items():
            if len(group) < self.failed_login_burst_threshold:
                continue
            ordered = sorted(
                group,
                key=lambda item: (item[0] is None, item[0] or datetime.min, item[1]),
            )
            finding = self._failed_login_burst_for_group(key, ordered)
            if finding is not None:
                findings.append(finding)
        return findings

    def _failed_login_burst_for_group(
        self,
        key: tuple[str, str, str],
        events: list[tuple[datetime | None, int, EventRecord]],
    ) -> EventFinding | None:
        if any(timestamp is None for timestamp, _index, _event in events):
            burst_events = events[: self.failed_login_burst_threshold]
        else:
            burst_events = []
            for start_index, (start_time, _index, _event) in enumerate(events):
                if start_time is None:
                    continue
                window_end = start_time + self.failed_login_burst_window
                candidates = [
                    item
                    for item in events[start_index:]
                    if item[0] is not None and item[0] <= window_end
                ]
                if len(candidates) >= self.failed_login_burst_threshold:
                    burst_events = candidates[: self.failed_login_burst_threshold]
                    break
        if len(burst_events) < self.failed_login_burst_threshold:
            return None

        first_time = burst_events[0][0]
        last_time = burst_events[-1][0]
        event = burst_events[-1][2]
        computer, user, source_address = key
        return EventFinding(
            rule_id="event.failed_logon_burst",
            severity="medium",
            title="Repeated failed logons observed",
            description=(
                "Multiple failed logons for the same host, user, and source address "
                "were observed inside the configured burst window."
            ),
            event=event,
            evidence={
                "computer": computer,
                "user": user,
                "source_address": source_address,
                "count": len(burst_events),
                "threshold": self.failed_login_burst_threshold,
                "window_minutes": int(self.failed_login_burst_window.total_seconds() // 60),
                "first_seen": None if first_time is None else first_time.isoformat(),
                "last_seen": None if last_time is None else last_time.isoformat(),
            },
        )

    def _detect_suspicious_process_creation(self, event: EventRecord) -> EventFinding | None:
        if event.event_id != self.PROCESS_CREATE:
            return None
        message = self._event_text(event)
        if not any(name in message for name in self.suspicious_processes):
            return None
        if not any(keyword in message for keyword in self.critical_keywords):
            return None
        return EventFinding(
            rule_id="event.suspicious_process_creation",
            severity="high",
            title="Suspicious process creation near venue control context",
            description=(
                "A suspicious administrative process appears in a billing or venue-control context."
            ),
            event=event,
            evidence={"message": event.message, "data": event.data},
        )

    def _detect_service_install_or_change(self, event: EventRecord) -> EventFinding | None:
        if event.event_id not in self.SERVICE_EVENTS and event.event_id != self.SERVICE_INSTALL:
            return None
        message = self._event_text(event)
        if not any(keyword in message for keyword in self.critical_keywords):
            return None
        severity = "high" if event.event_id in {4697, 7040, 7045} else "medium"
        return EventFinding(
            rule_id="event.critical_service_change",
            severity=severity,
            title="Critical venue service changed state",
            description="A billing, restoration, logging, or protection service changed state.",
            event=event,
            evidence={"event_id": event.event_id, "message": event.message},
        )

    def _detect_registry_modification(self, event: EventRecord) -> EventFinding | None:
        if event.event_id != self.REGISTRY_MODIFY:
            return None
        message = self._event_text(event)
        watched_markers = [
            "currentversion\\run",
            "currentcontrolset\\services",
            "windows defender",
            "powershell",
            "internet settings",
            "tcpip\\parameters",
            "billing",
        ]
        if not any(marker in message for marker in watched_markers):
            return None
        return EventFinding(
            rule_id="event.sensitive_registry_modification",
            severity="medium",
            title="Sensitive registry modification",
            description=(
                "A registry path affecting startup, services, security, network, "
                "or billing configuration changed."
            ),
            event=event,
            evidence={"message": event.message, "data": event.data},
        )

    def _detect_log_clearing(self, event: EventRecord) -> EventFinding | None:
        if event.event_id != self.LOG_CLEARED:
            return None
        return EventFinding(
            rule_id="event.security_log_cleared",
            severity="critical",
            title="Windows Security log cleared",
            description="The Windows Security event log was cleared.",
            event=event,
            evidence={"user": event.user, "computer": event.computer},
        )

    @staticmethod
    def _event_text(event: EventRecord) -> str:
        values = [event.message, event.source, event.channel, event.user or ""]
        values.extend(str(value) for value in event.data.values())
        return " ".join(values).lower()

    @staticmethod
    def _failed_login_group_key(event: EventRecord) -> tuple[str, str, str]:
        user = event.user or str(
            event.data.get("TargetUserName")
            or event.data.get("SubjectUserName")
            or event.data.get("AccountName")
            or ""
        )
        source_address = str(
            event.data.get("IpAddress")
            or event.data.get("SourceNetworkAddress")
            or event.data.get("WorkstationName")
            or ""
        )
        return (event.computer, user, source_address)

    @staticmethod
    def _parse_timestamp(value: str | None) -> datetime | None:
        if value is None:
            return None
        normalized = value.strip()
        if not normalized:
            return None
        if normalized.endswith("Z"):
            normalized = f"{normalized[:-1]}+00:00"
        try:
            parsed = datetime.fromisoformat(normalized)
        except ValueError:
            return None
        if parsed.tzinfo is not None:
            return parsed.astimezone(timezone.utc).replace(tzinfo=None)
        return parsed
