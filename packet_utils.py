
"""Packet parsing helpers for live capture and PCAP/PCAPNG analysis.

Extracts network metadata without storing application payload contents.
Supports IPv4, IPv6, TCP, UDP, ICMP, ICMPv6 and IGMP/IGMPv3.
"""

from __future__ import annotations

import math
from typing import Any
from pathlib import Path

import pandas as pd
from scapy.all import IP, IPv6, TCP, UDP
from scapy.utils import PcapReader


PACKET_COLUMNS = [
    "timestamp",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "proto",
    "length",
    "tcp_flags",
    "is_syn",
    "ip_version",
    "ip_length",
    "ip_header_length",
    "transport_header_length",
    "payload_length",
    "tcp_window",
    "tcp_seq",
    "tcp_ack",
]


def safe_payload_length(layer: Any) -> int:
    """Return payload length without retaining payload contents."""

    try:
        return len(bytes(layer.payload))
    except Exception:
        return 0


def safe_layer(packet: Any, name: str) -> Any | None:
    """Safely retrieve a Scapy layer by name."""

    try:
        return packet.getlayer(name)
    except Exception:
        return None


def safe_packet_length(layer: Any, fallback: int = 0) -> int:
    """Safely calculate serialized layer length."""

    try:
        return int(len(layer))
    except Exception:
        return fallback


def get_ip_protocol_number(ip_layer: Any, ip_version: int) -> int:
    """Get IPv4 Protocol or IPv6 Next Header value."""

    field = "proto" if ip_version == 4 else "nh"

    try:
        return int(getattr(ip_layer, field))
    except (AttributeError, TypeError, ValueError):
        return -1


def get_ipv4_header_length(ip_layer: Any) -> int:
    """Get IPv4 header length, including IPv4 options."""

    try:
        return max(20, int(ip_layer.ihl or 5) * 4)
    except (AttributeError, TypeError, ValueError):
        return 20


def get_ipv6_header_length(
    ip_layer: Any,
    transport_layer: Any | None = None,
) -> int:
    """
    Calculate IPv6 header bytes before the transport layer.

    Includes extension headers when Scapy has successfully
    dissected the transport layer.
    """

    base_length = 40

    if transport_layer is None:
        return base_length

    try:
        ip_total_length = len(ip_layer)
        transport_total_length = len(transport_layer)

        calculated = ip_total_length - transport_total_length

        return max(base_length, int(calculated))

    except Exception:
        return base_length


def packet_to_record(packet: Any) -> dict[str, Any] | None:
    """
    Extract packet metadata.

    Supported:
        IPv4
        IPv6
        TCP
        UDP
        IGMP / IGMPv3
        ICMP
        ICMPv6

    No application payload contents are retained.
    """

    # =========================================================
    # 1. IDENTIFY IP LAYER
    # =========================================================

    if packet.haslayer(IP):

        ip_layer = packet[IP]

        src_ip = str(ip_layer.src)
        dst_ip = str(ip_layer.dst)

        ip_version = 4

        ip_header_length = get_ipv4_header_length(ip_layer)

    elif packet.haslayer(IPv6):

        ip_layer = packet[IPv6]

        src_ip = str(ip_layer.src)
        dst_ip = str(ip_layer.dst)

        ip_version = 6

        ip_header_length = 40

    else:
        return None

    # =========================================================
    # 2. IP PACKET LENGTH
    # =========================================================

    ip_length = safe_packet_length(
        ip_layer,
        fallback=safe_packet_length(packet),
    )

    ip_protocol_number = get_ip_protocol_number(
        ip_layer,
        ip_version,
    )

    # =========================================================
    # 3. INITIALIZE TRANSPORT METADATA
    # =========================================================

    proto = "OTHER"

    src_port = None
    dst_port = None

    tcp_flags = 0

    tcp_window = None
    tcp_seq = None
    tcp_ack = None

    transport_header_length = 0
    payload_length = 0

    is_syn = 0

    transport_layer = None

    # =========================================================
    # 4. TCP
    # =========================================================

    if packet.haslayer(TCP):

        tcp = packet[TCP]

        transport_layer = tcp

        proto = "TCP"

        src_port = int(tcp.sport)
        dst_port = int(tcp.dport)

        tcp_flags = int(tcp.flags)

        tcp_window = int(tcp.window)
        tcp_seq = int(tcp.seq)
        tcp_ack = int(tcp.ack)

        try:
            data_offset = int(tcp.dataofs or 5)
        except (TypeError, ValueError):
            data_offset = 5

        transport_header_length = max(
            20,
            data_offset * 4,
        )

        payload_length = safe_payload_length(tcp)

        # Initial SYN without ACK.
        is_syn = int(
            bool(tcp_flags & 0x02)
            and not bool(tcp_flags & 0x10)
        )

    # =========================================================
    # 5. UDP
    # =========================================================

    elif packet.haslayer(UDP):

        udp = packet[UDP]

        transport_layer = udp

        proto = "UDP"

        src_port = int(udp.sport)
        dst_port = int(udp.dport)

        transport_header_length = 8

        payload_length = safe_payload_length(udp)

    # =========================================================
    # 6. IGMP / IGMPv3
    # =========================================================

    elif (
        ip_version == 4
        and (
            ip_protocol_number == 2
            or packet.haslayer("IGMP")
            or packet.haslayer("IGMPv3mr")
        )
    ):

        proto = "IGMP"

        # IGMP base header is 8 bytes.
        transport_header_length = 8

        # Includes additional IGMPv3 group records, if present.
        payload_length = max(
            0,
            ip_length - ip_header_length - transport_header_length,
        )

        # IGMP has no TCP/UDP source or destination ports.
        src_port = None
        dst_port = None

    # =========================================================
    # 7. ICMP / ICMPv6
    # =========================================================

    elif (
        packet.haslayer("ICMP")
        or packet.haslayer("ICMPv6")
        or (ip_version == 4 and ip_protocol_number == 1)
        or (ip_version == 6 and ip_protocol_number == 58)
    ):

        proto = "ICMP"

        icmp_layer = (
            safe_layer(packet, "ICMP")
            or safe_layer(packet, "ICMPv6")
        )

        transport_layer = icmp_layer

        transport_header_length = 8

        if icmp_layer is not None:

            payload_length = safe_payload_length(
                icmp_layer
            )

        else:

            payload_length = max(
                0,
                ip_length - ip_header_length - 8,
            )

    # =========================================================
    # 8. IPV6 EXTENSION HEADER ACCOUNTING
    # =========================================================

    if ip_version == 6:

        ip_header_length = get_ipv6_header_length(
            ip_layer,
            transport_layer,
        )

    # =========================================================
    # 9. TIMESTAMP
    # =========================================================

    try:
        timestamp = float(packet.time)

        if not math.isfinite(timestamp):
            timestamp = 0.0

    except (AttributeError, TypeError, ValueError):
        timestamp = 0.0

    # =========================================================
    # 10. ORIGINAL PACKET LENGTH
    # =========================================================

    try:
        # Preserve the existing Ethernet-inclusive length.
        length = int(len(packet))

    except Exception:
        length = ip_length

    # =========================================================
    # 11. RETURN METADATA
    # =========================================================

    return {
        "timestamp": timestamp,

        "src_ip": src_ip,
        "dst_ip": dst_ip,

        "src_port": src_port,
        "dst_port": dst_port,

        "proto": proto,

        "length": length,

        "tcp_flags": tcp_flags,
        "is_syn": is_syn,

        "ip_version": ip_version,

        "ip_length": ip_length,
        "ip_header_length": ip_header_length,

        "transport_header_length": transport_header_length,
        "payload_length": payload_length,

        "tcp_window": tcp_window,
        "tcp_seq": tcp_seq,
        "tcp_ack": tcp_ack,
    }


# =============================================================
# 12. CONVERT RECORDS TO DATAFRAME
# =============================================================

def records_to_dataframe(
    records: list[dict[str, Any]],
) -> pd.DataFrame:

    if not records:
        return pd.DataFrame(columns=PACKET_COLUMNS)

    frame = pd.DataFrame.from_records(records)

    for column in PACKET_COLUMNS:

        if column not in frame.columns:
            frame[column] = None

    frame = frame[PACKET_COLUMNS].copy()

    numeric_columns = [
        "timestamp",
        "src_port",
        "dst_port",
        "length",
        "tcp_flags",
        "is_syn",
        "ip_version",
        "ip_length",
        "ip_header_length",
        "transport_header_length",
        "payload_length",
        "tcp_window",
        "tcp_seq",
        "tcp_ack",
    ]

    for column in numeric_columns:

        frame[column] = pd.to_numeric(
            frame[column],
            errors="coerce",
        )

    frame["timestamp"] = frame["timestamp"].fillna(0.0)

    frame["length"] = (
        frame["length"]
        .fillna(0)
        .astype(int)
    )

    frame["is_syn"] = (
        frame["is_syn"]
        .fillna(0)
        .astype(int)
    )

    frame["ip_version"] = (
        frame["ip_version"]
        .fillna(0)
        .astype(int)
    )

    frame["src_ip"] = (
        frame["src_ip"]
        .fillna("unknown")
        .astype(str)
    )

    frame["dst_ip"] = (
        frame["dst_ip"]
        .fillna("unknown")
        .astype(str)
    )

    frame["proto"] = (
        frame["proto"]
        .fillna("OTHER")
        .astype(str)
    )

    return frame


# =============================================================
# 13. READ PCAP / PCAPNG
# =============================================================

def read_pcap_file(
    file_path: str | Path,
) -> pd.DataFrame:
    """Read PCAP/PCAPNG and extract packet metadata."""

    records: list[dict[str, Any]] = []

    with PcapReader(str(file_path)) as reader:

        for packet in reader:

            record = packet_to_record(packet)

            if record is not None:
                records.append(record)

    return records_to_dataframe(records)
