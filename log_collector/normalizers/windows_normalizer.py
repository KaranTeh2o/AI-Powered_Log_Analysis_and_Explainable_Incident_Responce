from datetime import datetime
class WindowsLogNormalizer:

    def normalize(self, log):

        event_id = str(log.get("EventID", "unknown"))

        # Determine event category
        event_mapping = {
            "4624": "authentication",
            "4625": "authentication",
            "4688": "process_creation",
            "4720": "account_management",
            "4732": "account_management"
        }

        event_type = event_mapping.get(
            event_id, "unknown"
        )

        # Assign initial severity
        severity_mapping = {
            "4624": "low",
            "4625": "medium",
            "4688": "low",
            "4720": "medium",
            "4732": "medium"
        }

        severity = severity_mapping.get(
            event_id, "unknown"
        )

        # Extract timestamp
        timestamp = log.get("TimeCreated")

        try:
            timestamp = datetime.fromisoformat(
                timestamp
            ).isoformat()
        except (ValueError, TypeError):
            timestamp = None

        # Extract username from event message
        message = log.get("Message", "")

        return {
            "timestamp": timestamp,
            "source": "Windows",
            "event_id": event_id,
            "event_type": event_type,
            "username": None,
            "source_ip": None,
            "hostname": log.get("Computer"),
            "severity": severity,
            "description": message,
            "raw_event": log
        }

    def normalize_all(self, logs):

        normalized_logs = []

        for log in logs:
            normalized_logs.append(
                self.normalize(log)
            )

        return normalized_logs
