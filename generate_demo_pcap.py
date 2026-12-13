"""Create a repeatable offline PCAP with normal traffic and a controlled SYN scan."""
from pathlib import Path

from scapy.all import Ether, IP, TCP, UDP, Raw, wrpcap


def main() -> None:
    output_dir = Path(__file__).resolve().parent / "data"
    output_dir.mkdir(parents=True, exist_ok=True)
    output_file = output_dir / "demo_traffic.pcap"

    packets = []
    base = 1_760_000_000.0
    client_mac = "02:00:00:00:00:01"
    server_mac = "02:00:00:00:00:02"
    scanner_mac = "02:00:00:00:00:99"
    target_mac = "02:00:00:00:00:10"

    # Three ordinary TCP conversations with SYN/SYN-ACK/data/FIN sequences.
    conversations = [
        ("192.168.1.20", "1.1.1.1", 51001, 443),
        ("192.168.1.21", "93.184.216.34", 51002, 80),
    ]
    for index, (client, server, client_port, server_port) in enumerate(conversations):
        t = base + index * 0.5
        packets.extend([
            Ether(src=client_mac, dst=server_mac)/IP(src=client, dst=server)/TCP(sport=client_port, dport=server_port, flags="S", window=64240),
            Ether(src=server_mac, dst=client_mac)/IP(src=server, dst=client)/TCP(sport=server_port, dport=client_port, flags="SA", window=65535),
            Ether(src=client_mac, dst=server_mac)/IP(src=client, dst=server)/TCP(sport=client_port, dport=server_port, flags="A", window=64240),
            Ether(src=client_mac, dst=server_mac)/IP(src=client, dst=server)/TCP(sport=client_port, dport=server_port, flags="PA")/Raw(load=b"GET / HTTP/1.1"),
            Ether(src=server_mac, dst=client_mac)/IP(src=server, dst=client)/TCP(sport=server_port, dport=client_port, flags="PA")/Raw(load=b"HTTP/1.1 200 OK"),
            Ether(src=client_mac, dst=server_mac)/IP(src=client, dst=server)/TCP(sport=client_port, dport=server_port, flags="FA"),
            Ether(src=server_mac, dst=client_mac)/IP(src=server, dst=client)/TCP(sport=server_port, dport=client_port, flags="FA"),
        ])
        for offset, packet in enumerate(packets[-7:]):
            packet.time = t + offset * 0.02

    # A few normal DNS request/response pairs.
    for index in range(4):
        t = base + 2.0 + index * 0.15
        client_port = 53000 + index
        query = Ether(src=client_mac, dst=server_mac)/IP(src="192.168.1.20", dst="8.8.8.8")/UDP(sport=client_port, dport=53)/Raw(load=b"dns-query")
        response = Ether(src=server_mac, dst=client_mac)/IP(src="8.8.8.8", dst="192.168.1.20")/UDP(sport=53, dport=client_port)/Raw(load=b"dns-response")
        query.time = t
        response.time = t + 0.025
        packets.extend([query, response])

    # Controlled SYN probe: one source touches many destination ports.
    scanner = "192.168.1.99"
    target = "192.168.1.10"
    for index, destination_port in enumerate(range(20, 55)):
        packet = (
            Ether(src=scanner_mac, dst=target_mac)
            / IP(src=scanner, dst=target)
            / TCP(sport=52000 + index, dport=destination_port, flags="S", window=64240)
        )
        packet.time = base + 8.0 + index * 0.035
        packets.append(packet)

    packets.sort(key=lambda packet: float(packet.time))
    wrpcap(str(output_file), packets)
    print(f"Created {output_file} with {len(packets)} packets.")
    print("Scenario: normal TCP/UDP conversations plus a controlled 35-port SYN scan.")
    print("Offline test only: no packets are transmitted onto a network.")


if __name__ == "__main__":
    main()
