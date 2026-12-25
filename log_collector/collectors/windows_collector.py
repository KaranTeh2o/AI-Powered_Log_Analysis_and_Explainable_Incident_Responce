
import win32evtlog
import win32evtlogutil
from datetime import datetime, timezone


class WindowsLogCollector:

    def __init__(self):
        self.channels = [
            "Security",
            "System",
            "Application"
        ]

        self.server = "localhost"

    def collect_channel(self, channel, max_events=500):

        print(f"[COLLECTING] {channel} logs...")

        handle = win32evtlog.OpenEventLog(
            self.server,
            channel
        )

        flags = (
            win32evtlog.EVENTLOG_BACKWARDS_READ |
            win32evtlog.EVENTLOG_SEQUENTIAL_READ
        )

        events = []

        try:
            while len(events) < max_events:

                batch = win32evtlog.ReadEventLog(
                    handle,
                    flags,
                    0
                )

                if not batch:
                    break

                for event in batch:

                    event_data = {
                        "RecordID": event.RecordNumber,
                        "EventID": event.EventID & 0xFFFF,
                        "TimeCreated": event.TimeGenerated.isoformat(),
                        "Computer": event.ComputerName,
                        "Source": event.SourceName,
                        "Channel": channel,
                        "EventType": event.EventType,
                        "Message": None
                    }

                    try:
                        event_data["Message"] = (
                            win32evtlogutil.SafeFormatMessage(
                                event, channel
                            )
                        )
                    except Exception:
                        event_data["Message"] = (
                            str(event.StringInserts)
                            if event.StringInserts else ""
                        )

                    events.append(event_data)

                    if len(events) >= max_events:
                        break

        finally:
            win32evtlog.CloseEventLog(handle)

        print(f"[SUCCESS] {len(events)} events collected")

        return events

    def collect_all(self, max_events=500):

        all_events = []

        for channel in self.channels:

            try:
                events = self.collect_channel(
                    channel, max_events
                )
                all_events.extend(events)

            except Exception as error:
                print(f"[ERROR] {channel}: {error}")

        return all_events
