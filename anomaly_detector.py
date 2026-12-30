
import time
from collections import defaultdict, deque

from scapy.all import IP, TCP, UDP


class AnomalyDetector:

    def __init__(self, window_seconds=10):
        self.window_seconds = window_seconds
        self.events = deque()
        self.connection_attempts = defaultdict(int)
        self.port_attempts = defaultdict(int)
        self.last_alert = {}

    def reset(self):
        self.events.clear()
        self.connection_attempts.clear()
        self.port_attempts.clear()
        self.last_alert.clear()

    def _alert_allowed(self, key, cooldown=10):
        now = time.time()

        if now - self.last_alert.get(key, 0) >= cooldown:
            self.last_alert[key] = now
            return True

        return False

    def analyze(self, packet):
        now = time.time()
        alerts = []

        self.events.append(now)

        while self.events and now - self.events[0] > self.window_seconds:
            self.events.popleft()

        if len(self.events) > 100:
            if self._alert_allowed("traffic_burst"):
                alerts.append(
                    "HIGH TRAFFIC: More than 100 packets in 10 seconds."
                )

        if IP in packet and TCP in packet:
            source = packet[IP].src
            destination = packet[IP].dst
            destination_port = packet[TCP].dport
            flags = int(packet[TCP].flags)

            # TCP SYN without ACK: possible connection attempt
            if flags & 0x02 and not flags & 0x10:
                key = (source, destination)
                self.connection_attempts[key] += 1

                if self.connection_attempts[key] > 20:
                    alert_key = f"connection_{source}_{destination}"

                    if self._alert_allowed(alert_key):
                        alerts.append(
                            f"REPEATED CONNECTION ATTEMPTS: "
                            f"{source} -> {destination}"
                        )

                port_key = (source, destination, destination_port)
                self.port_attempts[port_key] += 1

                if self.port_attempts[port_key] > 15:
                    alert_key = (
                        f"port_{source}_{destination}_{destination_port}"
                    )

                    if self._alert_allowed(alert_key):
                        alerts.append(
                            f"REPEATED PORT ATTEMPTS: "
                            f"{source} -> {destination}:{destination_port}"
                        )

        return alerts
