
from scapy.all import AsyncSniffer


# Your Wi-Fi adapter
DEFAULT_INTERFACE = "Realtek RTL8852BE WiFi 6 802.11ax PCIe Adapter"


class PacketCapture:

    def __init__(self, packet_callback, interface=DEFAULT_INTERFACE):
        self.packet_callback = packet_callback
        self.interface = interface
        self.sniffer = None

    @property
    def is_running(self):
        return self.sniffer is not None and self.sniffer.running

    def start(self, capture_filter=""):

        if self.is_running:
            raise RuntimeError("Packet capture is already running.")

        try:
            self.sniffer = AsyncSniffer(
                iface=self.interface,
                filter=capture_filter if capture_filter else None,
                prn=self.packet_callback,
                store=False
            )

            self.sniffer.start()

        except Exception:
            self.sniffer = None
            raise

    def stop(self):

        if self.is_running:
            self.sniffer.stop()

        self.sniffer = None
