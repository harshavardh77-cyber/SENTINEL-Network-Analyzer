
from scapy.all import wrpcap, rdpcap
import os


def save_pcap(packets, filename):
    """Save captured packets to a PCAP file."""

    if not packets:
        raise ValueError("No packets available to save.")

    if not filename.lower().endswith(".pcap"):
        filename += ".pcap"

    wrpcap(filename, packets)

    return os.path.abspath(filename)


def load_pcap(filename):
    """Load packets from an existing PCAP file."""

    if not os.path.isfile(filename):
        raise FileNotFoundError("PCAP file not found.")

    packets = rdpcap(filename)

    return packets
 