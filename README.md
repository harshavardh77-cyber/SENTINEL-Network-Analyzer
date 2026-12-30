# SENTINEL - Network Analyzer
SENTINEL is a Python-based network packet analyzer that I built to explore how network traffic works and how packets can be captured, inspected and analyzed.
The application provides a graphical interface for monitoring live network traffic and viewing useful information about captured packets.
## What it does
- Captures live packets from a selected network interface.
- Displays packet source, destination, protocol and size.
- Filters captured traffic using IP addresses, protocols and port numbers.
- Inspects packet headers and basic payload information.
- Tracks packet counts and protocol statistics.
- Displays network traffic through graphs.
- Saves captured packets to PCAP files and loads existing captures.
- Checks traffic for selected patterns that may indicate unusual activity.
## Built with
- Python
- Scapy
- CustomTkinter
- Matplotlib
## Getting started
**1. Clone the repository**
```bash
git clone https://github.com/harshavard77-cyber/SENTINEL-Network-Analyzer.git
```
**2. Open the project folder**
```bash
cd SENTINEL-Network-Analyzer
```
**3. Install the required packages**
```bash
pip install -r requirements.txt
```
**4. Run the application**
```bash
python main.py
```
On Windows, Npcap may be required for packet capture. Run the application with administrator privileges if necessary.
## Project files
| File | Purpose |
|---|---|
| `main.py` | Main application and GUI |
| `capture.py` | Live packet capture |
| `packet_statistics.py` | Packet statistics |
| `filters.py` | Packet filtering |
| `inspector.py` | Packet inspection |
| `visualizer.py` | Traffic graphs |
| `pcap_manager.py` | PCAP file handling |
| `anomaly_detector.py` | Basic anomaly detection |
## Notes
The anomaly detection module uses predefined thresholds and simple heuristics. Its alerts are indicators for further investigation, not proof of an attack.
This project was developed for learning and experimenting with network analysis. Use it only on networks you own or have permission to monitor.
## Author
Harsha Vardhan Reddy Kallu

Cybersecurity Student | Python | Network Security
## Application Preview

![SENTINEL Dashboard](Screenshot%202026-12-30%20204321.png)
