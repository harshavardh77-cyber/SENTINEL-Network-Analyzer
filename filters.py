
from scapy.all import IP, IPv6, TCP, UDP, ICMP


def matches_filter(packet, search_text=""):
    """Filter packets using a simple text search."""

    if not search_text:
        return True

    search_text = search_text.strip().lower()

    source = ""
    destination = ""
    protocol = "OTHER"
    ports = []

    if IP in packet:
        source = packet[IP].src
        destination = packet[IP].dst

    elif IPv6 in packet:
        source = packet[IPv6].src
        destination = packet[IPv6].dst

    if TCP in packet:
        protocol = "TCP"
        ports = [str(packet[TCP].sport), str(packet[TCP].dport)]

    elif UDP in packet:
        protocol = "UDP"
        ports = [str(packet[UDP].sport), str(packet[UDP].dport)]

    elif ICMP in packet:
        protocol = "ICMP"

    searchable_text = " ".join(
        [source, destination, protocol] + ports
    ).lower()

    return search_text in searchable_text
