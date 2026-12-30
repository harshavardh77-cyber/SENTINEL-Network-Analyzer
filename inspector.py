
from scapy.all import Ether, IP, IPv6, TCP, UDP, ICMP, Raw


def inspect_packet(packet):
    details = []

    details.append("========== PACKET INSPECTION ==========")
    details.append(f"Packet Length: {len(packet)} bytes")

    if Ether in packet:
        details.append("\n--- ETHERNET ---")
        details.append(f"Source MAC: {packet[Ether].src}")
        details.append(f"Destination MAC: {packet[Ether].dst}")
        details.append(f"EtherType: {hex(packet[Ether].type)}")

    if IP in packet:
        details.append("\n--- IPv4 ---")
        details.append(f"Source IP: {packet[IP].src}")
        details.append(f"Destination IP: {packet[IP].dst}")
        details.append(f"TTL: {packet[IP].ttl}")
        details.append(f"IP Protocol: {packet[IP].proto}")

    elif IPv6 in packet:
        details.append("\n--- IPv6 ---")
        details.append(f"Source IP: {packet[IPv6].src}")
        details.append(f"Destination IP: {packet[IPv6].dst}")
        details.append(f"Hop Limit: {packet[IPv6].hlim}")

    if TCP in packet:
        details.append("\n--- TCP ---")
        details.append(f"Source Port: {packet[TCP].sport}")
        details.append(f"Destination Port: {packet[TCP].dport}")
        details.append(f"Flags: {packet[TCP].flags}")
        details.append(f"Sequence Number: {packet[TCP].seq}")

    elif UDP in packet:
        details.append("\n--- UDP ---")
        details.append(f"Source Port: {packet[UDP].sport}")
        details.append(f"Destination Port: {packet[UDP].dport}")

    elif ICMP in packet:
        details.append("\n--- ICMP ---")
        details.append(f"Type: {packet[ICMP].type}")
        details.append(f"Code: {packet[ICMP].code}")

    if Raw in packet:
        payload = bytes(packet[Raw].load)
        details.append("\n--- PAYLOAD SUMMARY ---")
        details.append(f"Payload Size: {len(payload)} bytes")
        details.append(f"Payload Hex (first 64 bytes): {payload[:64].hex()}")

    details.append("\n========== END INSPECTION ==========")

    return "\n".join(details)
