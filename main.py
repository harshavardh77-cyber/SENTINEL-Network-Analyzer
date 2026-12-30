
import customtkinter as ctk
from tkinter import ttk, filedialog, messagebox
from queue import Queue, Empty
from collections import Counter
from datetime import datetime
import time

from scapy.all import IP, IPv6, TCP, UDP, ICMP

from capture import PacketCapture
from packet_statistics import PacketStatistics
from filters import matches_filter
from inspector import inspect_packet
from visualizer import show_protocol_chart, show_traffic_chart
from pcap_manager import save_pcap, load_pcap
from anomaly_detector import AnomalyDetector


WIFI_INTERFACE = "Realtek RTL8852BE WiFi 6 802.11ax PCIe Adapter"

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")


class AdvancedPacketSniffer:

    def __init__(self, root):
        self.root = root
        self.root.title("SENTINEL | Network Intelligence")
        self.root.geometry("1450x850")
        self.root.minsize(1100, 700)
        self.root.configure(fg_color="#080F1C")

        self.packet_queue = Queue()
        self.packets = []
        self.visible_rows = {}
        self.protocol_counts = Counter()

        self.stats = PacketStatistics()
        self.detector = AnomalyDetector()

        self.capture = PacketCapture(
            packet_callback=self.receive_packet,
            interface=WIFI_INTERFACE
        )

        self.running = False
        self.second_start = time.time()
        self.second_packets = 0
        self.timeline_times = []
        self.timeline_counts = []

        self.build_dashboard()

        self.root.after(100, self.process_queue)
        self.root.protocol("WM_DELETE_WINDOW", self.close_application)

   

    def build_dashboard(self):

        self.sidebar = ctk.CTkFrame(
            self.root,
            width=220,
            corner_radius=0,
            fg_color="#0D1728"
        )
        self.sidebar.pack(side="left", fill="y")
        self.sidebar.pack_propagate(False)

        ctk.CTkLabel(
            self.sidebar,
            text="◈ SENTINEL",
            font=("Arial", 24, "bold"),
            text_color="#35C8FF"
        ).pack(pady=(30, 8))

        ctk.CTkLabel(
            self.sidebar,
            text="NETWORK INTELLIGENCE",
            font=("Arial", 9),
            text_color="#7186A3"
        ).pack(pady=(0, 35))

        self.nav_button("Dashboard", self.show_dashboard)
        self.nav_button("Packet Monitor", self.focus_packets)
        self.nav_button("Protocol Analytics", self.protocol_chart)
        self.nav_button("Traffic Timeline", self.traffic_chart)
        self.nav_button("Save PCAP", self.save_capture)
        self.nav_button("Open PCAP", self.open_capture)

        ctk.CTkLabel(
            self.sidebar,
            text="SYSTEM STATUS",
            text_color="#7186A3",
            font=("Arial", 10, "bold")
        ).pack(side="bottom", pady=(0, 5))

        self.sidebar_status = ctk.CTkLabel(
            self.sidebar,
            text="● READY",
            text_color="#35D99A",
            font=("Arial", 12, "bold")
        )
        self.sidebar_status.pack(side="bottom", pady=(0, 25))

        # Main area

        self.main = ctk.CTkFrame(
            self.root,
            fg_color="#080F1C",
            corner_radius=0
        )
        self.main.pack(side="left", fill="both", expand=True)

        header = ctk.CTkFrame(
            self.main,
            fg_color="transparent"
        )
        header.pack(fill="x", padx=25, pady=(22, 12))

        ctk.CTkLabel(
            header,
            text="Network Security Dashboard",
            font=("Arial", 25, "bold"),
            text_color="#EAF3FF"
        ).pack(side="left")

        self.status_label = ctk.CTkLabel(
            header,
            text="● SYSTEM READY",
            text_color="#35D99A",
            font=("Arial", 12, "bold")
        )
        self.status_label.pack(side="right", padx=10)

        # Capture controls

        controls = ctk.CTkFrame(
            self.main,
            fg_color="#101D30",
            corner_radius=12
        )
        controls.pack(fill="x", padx=25, pady=8)

        self.capture_filter = ctk.CTkEntry(
            controls,
            placeholder_text="BPF capture filter (optional)",
            width=260
        )
        self.capture_filter.pack(side="left", padx=12, pady=12)

        self.start_button = ctk.CTkButton(
            controls,
            text="▶ START CAPTURE",
            fg_color="#087F66",
            hover_color="#096B58",
            command=self.start_capture
        )
        self.start_button.pack(side="left", padx=5, pady=12)

        self.stop_button = ctk.CTkButton(
            controls,
            text="■ STOP CAPTURE",
            fg_color="#A93245",
            hover_color="#872638",
            command=self.stop_capture
        )
        self.stop_button.pack(side="left", padx=5, pady=12)

        ctk.CTkButton(
            controls,
            text="CLEAR",
            fg_color="#263850",
            command=self.clear_packets
        ).pack(side="right", padx=12, pady=12)

        # Statistics cards

        cards = ctk.CTkFrame(
            self.main,
            fg_color="transparent"
        )
        cards.pack(fill="x", padx=25, pady=10)

        self.total_value = self.create_stat_card(
            cards, "TOTAL PACKETS", "0", "#35C8FF"
        )
        self.tcp_value = self.create_stat_card(
            cards, "TCP PACKETS", "0", "#4D9FFF"
        )
        self.udp_value = self.create_stat_card(
            cards, "UDP PACKETS", "0", "#A78BFA"
        )
        self.icmp_value = self.create_stat_card(
            cards, "ICMP PACKETS", "0", "#35D99A"
        )

        # Traffic statistics

        traffic = ctk.CTkFrame(
            self.main,
            fg_color="#101D30",
            corner_radius=12
        )
        traffic.pack(fill="x", padx=25, pady=8)

        self.traffic_label = ctk.CTkLabel(
            traffic,
            text="TRAFFIC  |  0 bytes  |  0 packets/sec  |  0 bytes/sec",
            text_color="#35C8FF",
            font=("Arial", 12, "bold")
        )
        self.traffic_label.pack(anchor="w", padx=15, pady=12)

        # Display filter

        filter_frame = ctk.CTkFrame(
            self.main,
            fg_color="transparent"
        )
        filter_frame.pack(fill="x", padx=25, pady=8)

        self.display_filter = ctk.CTkEntry(
            filter_frame,
            placeholder_text="Search protocol, IP address or port...",
            width=350
        )
        self.display_filter.pack(side="left", padx=(0, 8))

        ctk.CTkButton(
            filter_frame,
            text="APPLY FILTER",
            width=120,
            command=self.refresh_table
        ).pack(side="left")

        ctk.CTkButton(
            filter_frame,
            text="RESET",
            width=80,
            fg_color="#263850",
            command=self.reset_filter
        ).pack(side="left", padx=6)

        # Packet table

        table_frame = ctk.CTkFrame(
            self.main,
            fg_color="#101D30",
            corner_radius=12
        )
        table_frame.pack(
            fill="both",
            expand=True,
            padx=25,
            pady=8
        )

        columns = (
            "No", "Time", "Source",
            "Destination", "Protocol", "Length"
        )

        style = ttk.Style()
        style.theme_use("clam")

        style.configure(
            "Treeview",
            background="#101D30",
            foreground="#EAF3FF",
            fieldbackground="#101D30",
            rowheight=30,
            borderwidth=0
        )

        style.configure(
            "Treeview.Heading",
            background="#1B2B42",
            foreground="#35C8FF",
            font=("Arial", 10, "bold")
        )

        style.map(
            "Treeview",
            background=[("selected", "#145078")],
            foreground=[("selected", "white")]
        )

        self.packet_table = ttk.Treeview(
            table_frame,
            columns=columns,
            show="headings"
        )

        widths = [55, 110, 190, 190, 100, 80]

        for column, width in zip(columns, widths):
            self.packet_table.heading(column, text=column)
            self.packet_table.column(column, width=width)

        scrollbar = ttk.Scrollbar(
            table_frame,
            orient="vertical",
            command=self.packet_table.yview
        )

        self.packet_table.configure(
            yscrollcommand=scrollbar.set
        )

        self.packet_table.pack(
            side="left",
            fill="both",
            expand=True,
            padx=5,
            pady=5
        )

        scrollbar.pack(side="right", fill="y")

        self.packet_table.bind(
            "<<TreeviewSelect>>",
            self.show_selected_packet
        )

        # Bottom panels

        bottom = ctk.CTkFrame(
            self.main,
            fg_color="transparent"
        )
        bottom.pack(fill="both", padx=25, pady=(5, 15))

        inspection = ctk.CTkFrame(
            bottom,
            fg_color="#101D30",
            corner_radius=12
        )
        inspection.pack(
            side="left",
            fill="both",
            expand=True,
            padx=(0, 5)
        )

        ctk.CTkLabel(
            inspection,
            text="PACKET INSPECTION",
            text_color="#35C8FF",
            font=("Arial", 12, "bold")
        ).pack(anchor="w", padx=12, pady=8)

        self.details_text = ctk.CTkTextbox(
            inspection,
            height=120,
            fg_color="#0B1422",
            text_color="#A8E6FF",
            font=("Consolas", 11)
        )
        self.details_text.pack(
            fill="both",
            expand=True,
            padx=10,
            pady=(0, 10)
        )

        alerts = ctk.CTkFrame(
            bottom,
            fg_color="#101D30",
            corner_radius=12
        )
        alerts.pack(
            side="left",
            fill="both",
            expand=True,
            padx=(5, 0)
        )

        ctk.CTkLabel(
            alerts,
            text="ANOMALY DETECTION",
            text_color="#FF7185",
            font=("Arial", 12, "bold")
        ).pack(anchor="w", padx=12, pady=8)

        self.alerts_text = ctk.CTkTextbox(
            alerts,
            height=120,
            fg_color="#0B1422",
            text_color="#FF9AAB",
            font=("Consolas", 11)
        )
        self.alerts_text.pack(
            fill="both",
            expand=True,
            padx=10,
            pady=(0, 10)
        )

    

    def nav_button(self, text, command):
        ctk.CTkButton(
            self.sidebar,
            text=text,
            command=command,
            anchor="w",
            fg_color="transparent",
            hover_color="#1B2B42",
            text_color="#C9D8EA",
            height=42
        ).pack(fill="x", padx=12, pady=3)

    def create_stat_card(self, parent, title, value, color):

        card = ctk.CTkFrame(
            parent,
            fg_color="#101D30",
            corner_radius=12
        )
        card.pack(
            side="left",
            fill="both",
            expand=True,
            padx=5
        )

        ctk.CTkLabel(
            card,
            text=title,
            text_color="#8297B3",
            font=("Arial", 10, "bold")
        ).pack(pady=(15, 5))

        number = ctk.CTkLabel(
            card,
            text=value,
            text_color=color,
            font=("Arial", 27, "bold")
        )
        number.pack(pady=(0, 15))

        return number

   

    def receive_packet(self, packet):
        self.packet_queue.put(packet)

    def start_capture(self):

        if self.running:
            return

        try:
            self.capture.start(
                self.capture_filter.get().strip()
            )

            self.running = True
            self.status_label.configure(
                text="● CAPTURING",
                text_color="#35D99A"
            )
            self.sidebar_status.configure(
                text="● CAPTURING",
                text_color="#35D99A"
            )

        except Exception as error:
            messagebox.showerror("Capture Error", str(error))

    def stop_capture(self):

        if not self.running:
            return

        try:
            self.capture.stop()
            self.running = False

            self.status_label.configure(
                text="● STOPPED",
                text_color="#FF7185"
            )
            self.sidebar_status.configure(
                text="● STOPPED",
                text_color="#FF7185"
            )

        except Exception as error:
            messagebox.showerror("Stop Error", str(error))

   

    def get_protocol(self, packet):

        if TCP in packet:
            return "TCP"
        if UDP in packet:
            return "UDP"
        if ICMP in packet:
            return "ICMP"

        return "OTHER"

    def get_addresses(self, packet):

        if IP in packet:
            return packet[IP].src, packet[IP].dst

        if IPv6 in packet:
            return packet[IPv6].src, packet[IPv6].dst

        return "N/A", "N/A"

    
    def process_queue(self):

        processed = 0

        while processed < 200:

            try:
                packet = self.packet_queue.get_nowait()
            except Empty:
                break

            self.packets.append(packet)

            protocol = self.get_protocol(packet)
            self.protocol_counts[protocol] += 1

            self.stats.update(packet, protocol)
            self.second_packets += 1
            print("ANALYZING PACKET:", packet.summary())

            for alert in self.detector.analyze(packet):
                self.alerts_text.insert(
                    "end",
                    f"[{datetime.now():%H:%M:%S}] {alert}\n"
                )
                self.alerts_text.see("end")

            self.add_packet_to_table(packet, len(self.packets))
            processed += 1

        now = time.time()

        if now - self.second_start >= 1:
            self.timeline_times.append(
                datetime.now().strftime("%H:%M:%S")
            )
            self.timeline_counts.append(self.second_packets)

            self.timeline_times = self.timeline_times[-60:]
            self.timeline_counts = self.timeline_counts[-60:]

            self.second_packets = 0
            self.second_start = now

        self.update_statistics()
        self.root.after(100, self.process_queue)

    

    def add_packet_to_table(self, packet, number):

        if not matches_filter(
            packet,
            self.display_filter.get().strip()
        ):
            return

        source, destination = self.get_addresses(packet)

        values = (
            number,
            datetime.fromtimestamp(float(packet.time)).strftime(
                "%H:%M:%S.%f"
            )[:-3],
            source,
            destination,
            self.get_protocol(packet),
            len(packet)
        )

        item = self.packet_table.insert(
            "",
            "end",
            values=values
        )

        self.visible_rows[item] = packet

        children = self.packet_table.get_children()

        while len(children) > 1000:
            oldest = children[0]
            self.packet_table.delete(oldest)
            self.visible_rows.pop(oldest, None)
            children = self.packet_table.get_children()

    def refresh_table(self):

        self.packet_table.delete(
            *self.packet_table.get_children()
        )
        self.visible_rows.clear()

        for number, packet in enumerate(self.packets, start=1):
            self.add_packet_to_table(packet, number)

    def reset_filter(self):

        self.display_filter.delete(0, "end")
        self.refresh_table()

   

    def show_selected_packet(self, event=None):

        selection = self.packet_table.selection()

        if not selection:
            return

        packet = self.visible_rows.get(selection[0])

        if packet is None:
            return

        self.details_text.delete("1.0", "end")
        self.details_text.insert(
            "end",
            inspect_packet(packet)
        )

    

    def update_statistics(self):

        summary = self.stats.get_summary()

        self.total_value.configure(
            text=str(summary["total_packets"])
        )
        self.tcp_value.configure(
            text=str(summary["tcp"])
        )
        self.udp_value.configure(
            text=str(summary["udp"])
        )
        self.icmp_value.configure(
            text=str(summary["icmp"])
        )

        self.traffic_label.configure(
            text=(
                f"TRAFFIC  |  {summary['total_bytes']} bytes  |  "
                f"{summary['packets_per_second']:.1f} packets/sec  |  "
                f"{summary['bytes_per_second']:.1f} bytes/sec"
            )
        )

    

    def save_capture(self):

        if not self.packets:
            messagebox.showwarning(
                "No Packets",
                "Capture packets before saving."
            )
            return

        filename = filedialog.asksaveasfilename(
            defaultextension=".pcap",
            filetypes=[("PCAP files", "*.pcap")]
        )

        if not filename:
            return

        try:
            save_pcap(self.packets, filename)
            messagebox.showinfo(
                "Saved",
                "PCAP file saved successfully."
            )
        except Exception as error:
            messagebox.showerror("PCAP Error", str(error))

    def open_capture(self):

        filename = filedialog.askopenfilename(
            filetypes=[
                ("PCAP files", "*.pcap *.pcapng"),
                ("All files", "*.*")
            ]
        )

        if not filename:
            return

        try:
            loaded = load_pcap(filename)
            self.stop_capture()

            self.packets = list(loaded)
            self.stats.reset()
            self.protocol_counts.clear()
            self.detector.reset()

            self.packet_table.delete(
                *self.packet_table.get_children()
            )
            self.visible_rows.clear()

            self.alerts_text.delete("1.0", "end")

            for number, packet in enumerate(self.packets, start=1):
                protocol = self.get_protocol(packet)
                self.stats.update(packet, protocol)
                self.protocol_counts[protocol] += 1
                self.add_packet_to_table(packet, number)

            self.update_statistics()

            messagebox.showinfo(
                "PCAP Loaded",
                f"Loaded {len(self.packets)} packets."
            )

        except Exception as error:
            messagebox.showerror("PCAP Error", str(error))

   

    def protocol_chart(self):

        if not self.packets:
            messagebox.showwarning(
                "No Data",
                "Capture or load packets first."
            )
            return

        show_protocol_chart(self.protocol_counts)

    def traffic_chart(self):

        if not self.timeline_times:
            messagebox.showwarning(
                "No Data",
                "Capture live traffic first."
            )
            return

        show_traffic_chart(
            self.timeline_times,
            self.timeline_counts
        )

    

    def show_dashboard(self):
        self.packet_table.yview_moveto(0)

    def focus_packets(self):
        self.packet_table.focus_set()

   

    def clear_packets(self):

        if self.running:
            messagebox.showwarning(
                "Stop Capture",
                "Stop capture before clearing."
            )
            return

        self.packets.clear()
        self.protocol_counts.clear()
        self.stats.reset()
        self.detector.reset()

        self.timeline_times.clear()
        self.timeline_counts.clear()

        self.packet_table.delete(
            *self.packet_table.get_children()
        )
        self.visible_rows.clear()

        self.details_text.delete("1.0", "end")
        self.alerts_text.delete("1.0", "end")

        self.update_statistics()

    def close_application(self):

        try:
            if self.running:
                self.capture.stop()
        finally:
            self.root.destroy()


if __name__ == "__main__":

    root = ctk.CTk()
    app = AdvancedPacketSniffer(root)
    root.mainloop()
