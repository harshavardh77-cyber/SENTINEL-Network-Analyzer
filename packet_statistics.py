import time
from collections import Counter


class PacketStatistics:

    def __init__(self):
        self.reset()

    def reset(self):
        self.total_packets = 0
        self.total_bytes = 0
        self.protocols = Counter()
        self.start_time = time.time()

    def update(self, packet, protocol):
        self.total_packets += 1
        self.total_bytes += len(packet)
        self.protocols[protocol] += 1

    def get_summary(self):
        elapsed = max(time.time() - self.start_time, 0.001)

        return {
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "tcp": self.protocols["TCP"],
            "udp": self.protocols["UDP"],
            "icmp": self.protocols["ICMP"],
            "other": sum(
                count for name, count in self.protocols.items()
                if name not in ("TCP", "UDP", "ICMP")
            ),
            "packets_per_second": self.total_packets / elapsed,
            "bytes_per_second": self.total_bytes / elapsed
        }
