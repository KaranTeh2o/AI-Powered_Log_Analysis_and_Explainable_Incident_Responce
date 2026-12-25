
import win32evtlog
import xml.etree.ElementTree as ET
import sqlite3
import json
import time
import logging

from pathlib import Path
from datetime import datetime, timezone


BASE_DIR = Path(__file__).resolve().parent.parent
OUTPUT_DIR = BASE_DIR / "output"

DB_PATH = OUTPUT_DIR / "windows_continuous.db"

CHANNELS = [
    "Security",
    "System",
    "Application"
]

POLL_INTERVAL = 30
BATCH_SIZE = 500

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s"
)


class ContinuousWindowsCollector:

    def __init__(self):

        OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

        self.connection = sqlite3.connect(DB_PATH)

        self.connection.execute("""
            CREATE TABLE IF NOT EXISTS events (
                channel TEXT NOT NULL,
                record_id INTEGER NOT NULL,
                event_data TEXT NOT NULL,
                PRIMARY KEY (channel, record_id)
            )
        """)

        self.connection.execute("""
            CREATE TABLE IF NOT EXISTS checkpoints (
                channel TEXT PRIMARY KEY,
                last_record_id INTEGER NOT NULL
            )
        """)

        self.connection.commit()

    def get_checkpoint(self, channel):

        result = self.connection.execute(
            "SELECT last_record_id FROM checkpoints WHERE channel = ?",
            (channel,)
        ).fetchone()

        return result[0] if result else 0

    def parse_event(self, xml_data, channel):

        root = ET.fromstring(xml_data)

        namespace = {
            "e": "http://schemas.microsoft.com/win/2004/08/events/event"
        }

        system = root.find("e:System", namespace)

        event_id = system.findtext("e:EventID", default="", namespaces=namespace)

        record_id = system.findtext(
            "e:EventRecordID",
            default="0",
            namespaces=namespace
        )

        provider = system.find("e:Provider", namespace)

        time_element = system.find("e:TimeCreated", namespace)

        computer = system.findtext(
            "e:Computer",
            default="",
            namespaces=namespace
        )

        event_data = {}

        for element in root.findall(
            ".//e:EventData/e:Data", namespace
        ):
            name = element.get("Name", "Data")
            event_data[name] = element.text

        return {
            "RecordID": int(record_id),
            "EventID": int(event_id) if event_id else None,
            "TimeCreated": (
                time_element.get("SystemTime")
                if time_element is not None else None
            ),
            "Computer": computer,
            "Source": (
                provider.get("Name")
                if provider is not None else None
            ),
            "Channel": channel,
            "EventData": event_data,
            "RawXML": xml_data
        }

    def collect_channel(self, channel):

        last_id = self.get_checkpoint(channel)

        query = (
            f"*[System[EventRecordID > {last_id}]]"
        )

        flags = (
            win32evtlog.EvtQueryChannelPath
            | win32evtlog.EvtQueryForwardDirection
        )

        handle = win32evtlog.EvtQuery(
            channel,
            flags,
            query
        )

        collected = []

        try:

            while len(collected) < BATCH_SIZE:

                handles = win32evtlog.EvtNext(
                    handle,
                    min(32, BATCH_SIZE - len(collected)),
                    1000
                )

                if not handles:
                    break

                for event_handle in handles:

                    try:
                        xml_data = win32evtlog.EvtRender(
                            event_handle,
                            win32evtlog.EvtRenderEventXml
                        )

                        event = self.parse_event(
                            xml_data, channel
                        )

                        collected.append(event)

                    finally:
                        win32evtlog.EvtClose(event_handle)

        finally:
            win32evtlog.EvtClose(handle)

        return collected

    def save_events(self, channel, events):

        if not events:
            return 0

        max_record_id = max(
            event["RecordID"] for event in events
        )

        with self.connection:

            for event in events:

                self.connection.execute(
                    """
                    INSERT OR IGNORE INTO events
                    (channel, record_id, event_data)
                    VALUES (?, ?, ?)
                    """,
                    (
                        channel,
                        event["RecordID"],
                        json.dumps(event)
                    )
                )

            self.connection.execute(
                """
                INSERT INTO checkpoints
                (channel, last_record_id)
                VALUES (?, ?)
                ON CONFLICT(channel)
                DO UPDATE SET last_record_id =
                MAX(last_record_id, excluded.last_record_id)
                """,
                (channel, max_record_id)
            )

        return len(events)

    def export_data(self):

        rows = self.connection.execute(
            "SELECT event_data FROM events ORDER BY channel, record_id"
        ).fetchall()

        logs = [json.loads(row[0]) for row in rows]

        output_file = OUTPUT_DIR / "continuous_windows_logs.json"

        with open(output_file, "w", encoding="utf-8") as file:
            json.dump(logs, file, indent=4)

        logging.info("Total stored events: %s", len(logs))

    def run(self):

        logging.info("Continuous Windows Collector Started")

        try:

            while True:

                for channel in CHANNELS:

                    try:

                        events = self.collect_channel(channel)

                        count = self.save_events(
                            channel, events
                        )

                        if count:
                            logging.info(
                                "%s: %s new events saved",
                                channel, count
                            )

                    except Exception as error:

                        logging.exception(
                            "Error collecting %s: %s",
                            channel, error
                        )

                self.export_data()

                logging.info(
                    "Next collection in %s seconds",
                    POLL_INTERVAL
                )

                time.sleep(POLL_INTERVAL)

        except KeyboardInterrupt:

            logging.info("Collector stopped by user")

        finally:

            self.connection.close()


if __name__ == "__main__":

    collector = ContinuousWindowsCollector()
    collector.run()
