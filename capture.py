"""Background live packet capture using Scapy/Npcap."""
from __future__ import annotations

import os
import threading
from collections import deque
from typing import Any

from scapy.all import get_if_list, sniff

from packet_utils import packet_to_record


def get_capture_interfaces() -> list[dict[str, str]]:
    """Return friendly Windows adapter labels with Scapy/Npcap interface IDs."""
    interfaces: list[dict[str, str]] = []

    if os.name == "nt":
        try:
            from scapy.arch.windows import get_windows_if_list

            for item in get_windows_if_list():
                guid = str(item.get("guid") or "").strip()
                if not guid:
                    continue
                device_id = (
                    guid if guid.lower().startswith("\\device\\npf_")
                    else f"\\Device\\NPF_{guid}"
                )
                name = str(item.get("name") or "Network adapter")
                description = str(item.get("description") or "").strip()
                label = f"{name} — {description}" if description else name
                interfaces.append({"label": label, "value": device_id})
        except Exception:
            interfaces = []

    if not interfaces:
        try:
            interfaces = [{"label": name, "value": name} for name in get_if_list()]
        except Exception:
            interfaces = []

    unique: dict[str, dict[str, str]] = {}
    for item in interfaces:
        unique.setdefault(item["value"], item)
    return list(unique.values())


class CaptureManager:
    """Own one capture thread and a bounded, sequence-addressable metadata buffer."""

    def __init__(self, max_packets: int = 50_000) -> None:
        self._records: deque[tuple[int, dict[str, Any]]] = deque(maxlen=max_packets)
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._status = "Stopped"
        self._error: str | None = None
        self._interface: str | None = None
        self._next_sequence = 1
        self._total_captured = 0

    @property
    def status(self) -> str:
        return self._status

    @property
    def error(self) -> str | None:
        return self._error

    @property
    def interface(self) -> str | None:
        return self._interface

    @property
    def total_captured(self) -> int:
        with self._lock:
            return self._total_captured

    def is_running(self) -> bool:
        return bool(
            self._thread
            and self._thread.is_alive()
            and not self._stop_event.is_set()
        )

    def start(self, interface: str) -> tuple[bool, str]:
        if self.is_running():
            return False, "Capture is already running."

        self._stop_event.clear()
        self._error = None
        self._interface = interface
        self._status = "Starting"
        self._thread = threading.Thread(
            target=self._capture_loop,
            name="netguard-packet-capture",
            daemon=True,
        )
        self._thread.start()
        return True, f"Capture started on {interface}."

    def _capture_loop(self) -> None:
        self._status = "Running"
        try:
            while not self._stop_event.is_set():
                sniff(
                    iface=self._interface,
                    prn=self._handle_packet,
                    store=False,
                    timeout=1,
                )
            self._status = "Stopped"
        except Exception as exc:
            self._error = str(exc)
            self._status = "Error"

    def _handle_packet(self, packet: Any) -> None:
        record = packet_to_record(packet)
        if record is None:
            return
        with self._lock:
            sequence = self._next_sequence
            self._next_sequence += 1
            self._total_captured += 1
            self._records.append((sequence, record))

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.5)
        if not (self._thread and self._thread.is_alive()) and self._status != "Error":
            self._status = "Stopped"

    def get_records(self) -> list[dict[str, Any]]:
        """Compatibility helper returning the current bounded buffer."""
        with self._lock:
            return [record for _, record in self._records]

    def get_records_since(
        self,
        cursor: int,
    ) -> tuple[list[dict[str, Any]], int, int]:
        """Return records after cursor, new cursor, and number evicted unseen."""
        with self._lock:
            if not self._records:
                return [], max(int(cursor), self._next_sequence - 1), 0

            oldest_sequence = self._records[0][0]
            dropped = max(0, oldest_sequence - int(cursor) - 1)
            records = [
                record for sequence, record in self._records
                if sequence > int(cursor)
            ]
            new_cursor = self._next_sequence - 1
            return records, new_cursor, dropped

    def clear(self) -> None:
        with self._lock:
            self._records.clear()
            self._next_sequence = 1
            self._total_captured = 0
