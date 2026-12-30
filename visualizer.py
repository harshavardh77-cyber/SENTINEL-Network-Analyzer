
import matplotlib.pyplot as plt


def show_protocol_chart(protocol_counts):
    """Display protocol distribution."""

    if not protocol_counts:
        print("No packet statistics available.")
        return

    labels = list(protocol_counts.keys())
    values = list(protocol_counts.values())

    plt.figure(figsize=(8, 5))
    plt.pie(
        values,
        labels=labels,
        autopct="%1.1f%%",
        startangle=90
    )

    plt.title("Network Protocol Distribution")
    plt.axis("equal")
    plt.show()


def show_traffic_chart(timestamps, packet_counts):
    """Display packets captured over time."""

    if not timestamps or not packet_counts:
        print("No traffic data available.")
        return

    plt.figure(figsize=(9, 5))
    plt.plot(timestamps, packet_counts, marker="o")

    plt.xlabel("Capture Time")
    plt.ylabel("Packets Captured")
    plt.title("Network Traffic Timeline")
    plt.grid(True)
    plt.tight_layout()
    plt.show()
