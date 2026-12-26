from __future__ import annotations
import hashlib
import json
import math
import os
import shlex
import socket
import struct
import time
from dataclasses import dataclass
from typing import Optional, Any

from protocol import Packet, MSS, SYN, ACK, FIN, DATA, encode_packet, decode_packet
from channel import Channel, SendOutcome
from rto import RTOEstimator
from congestion import CongestionController

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 9000
MAX_CONTROL_RETRIES = 5
MAX_DATA_RETRIES = 10
INITIAL_CONTROL_RTO = 0.5
TIME_WAIT_MULTIPLIER = 2


@dataclass
class TransferStats:
    mode: str
    filename: str
    file_size: int = 0
    packets_sent: int = 0
    retransmissions: int = 0
    fast_retransmissions: int = 0
    timeouts: int = 0
    attempted_data_bytes: int = 0
    received_unique_bytes: int = 0
    start_time: Optional[float] = None
    end_time: Optional[float] = None
    integrity: str = "-"
    status: str = "CONNECTION_ERROR"

    def completion_time(self) -> float:
        if self.start_time is None or self.end_time is None:
            return 0.0
        return max(0.0, self.end_time - self.start_time)

    def throughput(self) -> float:
        duration = self.completion_time()
        return 0.0 if duration <= 0 else self.attempted_data_bytes / 1024.0 / duration

    def goodput(self) -> float:
        duration = self.completion_time()
        return 0.0 if duration <= 0 else self.received_unique_bytes / 1024.0 / duration


@dataclass
class OutstandingPacket:
    packet: Packet
    encoded: bytes
    payload_size: int
    sent_at: float
    retransmitted: bool = False
    transmissions: int = 1


class MiniTCPSender:
    def __init__(
        self,
        host: str = DEFAULT_HOST,
        port: int = DEFAULT_PORT,
        max_retries: int = MAX_CONTROL_RETRIES,
        max_data_retries: int = MAX_DATA_RETRIES,
    ) -> None:
        if not isinstance(host, str) or not host:
            raise ValueError("host must be a non-empty string")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("port must be an integer in [1, 65535]")
        if isinstance(max_retries, bool) or not isinstance(max_retries, int) or max_retries < 1:
            raise ValueError("max_retries must be a positive integer")
        if isinstance(max_data_retries, bool) or not isinstance(max_data_retries, int) or max_data_retries < 1:
            raise ValueError("max_data_retries must be a positive integer")

        self.host = host
        self.port = port
        self.address = (host, port)
        self.max_retries = max_retries
        self.max_data_retries = max_data_retries
        self.sock: Optional[socket.socket] = None
        self.channel: Optional[Channel] = None
        self.rto = RTOEstimator()
        self.congestion = CongestionController()
        self.isn = 0
        self.next_seq_num = 0
        self.send_base = 0
        self.remote_window = 65535
        self.stats: Optional[TransferStats] = None
        self.cwnd_history: list[dict[str, Any]] = []
        self.connected = False
        self.flow_control = False
        self.dashboard_enabled = False
        self.cc_algorithm = "reno"

    def _record_congestion(self) -> None:
        state = self.congestion.get_state()
        self.cwnd_history.append({
            "time": time.monotonic(),
            "cwnd": self.congestion.get_cwnd(),
            "ssthresh": self.congestion.get_ssthresh(),
            "state": getattr(state, "value", str(state)),
        })
        if self.dashboard_enabled and (len(self.cwnd_history) % 8 == 0 or len(self.cwnd_history) == 1):
            try:
                import matplotlib.pyplot as plt
                if not hasattr(self, "_dashboard_fig") or self._dashboard_fig is None:
                    self._dashboard_fig, self._dashboard_axes = plt.subplots(3, 1, figsize=(8, 7))
                    plt.ion()
                entries = self.cwnd_history
                t0 = entries[0]["time"]
                xs = [e["time"] - t0 for e in entries]
                for ax in self._dashboard_axes: ax.clear()
                self._dashboard_axes[0].plot(xs, [e["cwnd"] / MSS for e in entries], label="cwnd")
                self._dashboard_axes[0].plot(xs, [e["ssthresh"] / MSS for e in entries], label="ssthresh")
                self._dashboard_axes[0].legend(); self._dashboard_axes[0].set_ylabel("Window (MSS)")
                elapsed = max(xs[-1], 0.001)
                goodput = (self.stats.received_unique_bytes / 1024 / elapsed) if self.stats else 0
                self._dashboard_axes[1].plot(xs, [goodput] * len(xs)); self._dashboard_axes[1].set_ylabel("Goodput KiB/s")
                self._dashboard_axes[2].plot(xs, [e["cwnd"] / MSS for e in entries]); self._dashboard_axes[2].set_ylabel("cwnd trend")
                self._dashboard_fig.tight_layout(); self._dashboard_fig.canvas.draw()
            except ImportError:
                print("[DASHBOARD] Install matplotlib: python -m pip install matplotlib")
                self.dashboard_enabled = False

    @staticmethod
    def _make_packet(
        seq_num: int = 0,
        ack_num: int = 0,
        flags: int = 0,
        window: int = 65535,
        payload: bytes = b"",
    ) -> Packet:
        return Packet(seq_num=seq_num, ack_num=ack_num, flags=flags, window=window, payload=payload)

    def _transmit(
        self,
        packet: Packet,
        encoded: Optional[bytes] = None,
        *,
        count_as_data: bool = False,
        is_retransmit: bool = False,
        apply_impairments: bool = True,
        log_events: bool = True,
    ) -> SendOutcome:
        if self.channel is None or self.sock is None:
            raise ConnectionError("UDP channel is not initialized")
        wire_data = encode_packet(packet) if encoded is None else encoded
        outcome = self.channel.send(wire_data, self.sock, self.address, apply_impairments=apply_impairments)

        if count_as_data:
            assert self.stats is not None
            self.stats.packets_sent += 1
            self.stats.attempted_data_bytes += len(packet.payload)
            if is_retransmit:
                self.stats.retransmissions += 1

        if not outcome.accepted:
            raise ConnectionError("Channel could not accept an outgoing datagram")

        if log_events:
            if outcome.dropped:
                suffix = " (raw UDP: no retransmission)" if self.stats and self.stats.mode == "raw" else ""
                print(f"[LOSS] Seq #{packet.seq_num} dropped by channel{suffix}")
            else:
                if outcome.corrupted:
                    print(f"[CORRUPT] Seq #{packet.seq_num} bit flipped by channel")
                if outcome.reordered:
                    print(f"[REORDER] Seq #{packet.seq_num} delayed by channel")
        return outcome

    def _receive_packet(self, timeout: Optional[float] = None) -> Optional[Packet]:
        if self.sock is None:
            raise ConnectionError("UDP socket is not initialized")
        timeout = self.rto.get_rto() if timeout is None else timeout
        deadline = time.monotonic() + max(0.0, float(timeout))

        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            self.sock.settimeout(max(0.001, remaining))
            try:
                data, source = self.sock.recvfrom(65535)
            except socket.timeout:
                return None
            except OSError:
                raise
            if source != self.address:
                continue
            try:
                return decode_packet(data)
            except (ValueError, TypeError, struct.error):
                print("[CORRUPT] Invalid packet received")
                continue

    def _send_control_and_wait(
        self,
        packet: Packet,
        expected_flags: int,
        expected_ack: Optional[int] = None,
        *,
        label: str = "Control",
        timeout: float = INITIAL_CONTROL_RTO,
        backoff_on_timeout: bool = False,
        take_rtt_sample: bool = False,
    ) -> Packet:
        encoded = encode_packet(packet)
        for attempt in range(self.max_retries):
            sent_at = time.monotonic()
            self._transmit(packet, encoded=encoded, apply_impairments=False, log_events=False)
            deadline = time.monotonic() + max(0.001, timeout)

            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    response = None
                    break
                response = self._receive_packet(remaining)
                if response is None:
                    break
                if response.flags != expected_flags:
                    continue
                if expected_ack is not None and response.ack_num != expected_ack:
                    continue
                if take_rtt_sample and attempt == 0:
                    sample = time.monotonic() - sent_at
                    if sample > 0:
                        self.rto.update(sample)
                self.remote_window = response.window
                return response

            assert self.stats is not None
            self.stats.timeouts += 1
            suffix = " TIMEOUT -> Aborted." if attempt + 1 == self.max_retries else " TIMEOUT"
            print(f"[CONN] Sending {label} (attempt {attempt + 1}/{self.max_retries})...{suffix}")
            if backoff_on_timeout:
                timeout = self.rto.on_timeout()

        raise ConnectionError(f"Maximum retries exceeded while waiting for {label} response")

    @staticmethod
    def _decode_report(packet: Optional[Packet]) -> Optional[dict[str, Any]]:
        if packet is None or not packet.payload:
            return None
        try:
            decoded = json.loads(packet.payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None
        return decoded if isinstance(decoded, dict) else None

    def connect(
        self,
        filename: str,
        file_size: int,
        file_hash: str,
        mode: str,
        channel_settings: Optional[dict[str, float]] = None,
    ) -> None:
        self.isn = __import__("secrets").randbits(31)
        self.next_seq_num = self.isn + 1
        self.send_base = self.next_seq_num
        settings = channel_settings or {}
        metadata = {
            "type": "OPEN",
            "filename": os.path.basename(filename),
            "file_size": file_size,
            "sha256": file_hash,
            "mode": mode,
            "flow_control": {"enabled": self.flow_control, "buffer_bytes": 4096, "read_delay_ms": 10.0},
            "mss": MSS,
            "return_delay_ms": float(settings.get("delay_ms", 0.0)),
            "channel_params": {
                "loss": float(settings.get("loss", 0.0)),
                "corrupt": float(settings.get("corrupt", 0.0)),
                "delay_ms": float(settings.get("delay_ms", 0.0)),
                "reorder": float(settings.get("reorder", 0.0)),
            },
        }
        syn_packet = self._make_packet(
            seq_num=self.isn,
            ack_num=0,
            flags=SYN,
            window=65535,
            payload=json.dumps(metadata, separators=(",", ":")).encode("utf-8"),
        )
        response = self._send_control_and_wait(
            syn_packet,
            SYN | ACK,
            self.isn + 1,
            label="SYN",
            timeout=INITIAL_CONTROL_RTO,
            backoff_on_timeout=False,
        )
        self.remote_window = response.window
        final_ack = self._make_packet(seq_num=self.isn + 1, ack_num=response.seq_num + 1, flags=ACK, window=65535)
        self._transmit(final_ack, apply_impairments=False, log_events=False)
        self.connected = True
        print("[CONN] SYN -> SYN-ACK -> ACK (ESTABLISHED)")

    def _wait_for_peer_fin(self, fin_seq: int) -> tuple[Packet, Optional[dict[str, Any]]]:
        assert self.stats is not None
        fin_packet = self._make_packet(seq_num=fin_seq, ack_num=0, flags=FIN, window=65535)
        encoded_fin = encode_packet(fin_packet)
        peer_fin: Optional[Packet] = None
        report: Optional[dict[str, Any]] = None
        ack_seen = False

        for attempt in range(self.max_retries):
            if not ack_seen:
                self._transmit(fin_packet, encoded=encoded_fin, apply_impairments=False, log_events=False)
            deadline = time.monotonic() + max(INITIAL_CONTROL_RTO, self.rto.get_rto())

            while time.monotonic() < deadline:
                remaining = deadline - time.monotonic()
                incoming = self._receive_packet(remaining)
                if incoming is None:
                    break
                candidate_report = self._decode_report(incoming)
                if candidate_report is not None:
                    report = candidate_report
                    if self.stats.end_time is None:
                        self.stats.end_time = time.monotonic()
                if (incoming.flags & ACK) and incoming.ack_num == fin_seq + 1:
                    ack_seen = True
                if incoming.flags & FIN:
                    peer_fin = incoming
                    break

            if ack_seen and peer_fin is not None:
                break
            if not ack_seen:
                self.stats.timeouts += 1
                print(f"[CONN] Sending FIN (attempt {attempt + 1}/{self.max_retries})... TIMEOUT")
                self.rto.on_timeout()
            elif peer_fin is None:
                self.stats.timeouts += 1
                print("[CONN] Waiting for Receiver FIN... TIMEOUT")

        if not ack_seen or peer_fin is None:
            raise ConnectionError("Receiver did not complete FIN/ACK teardown")

        peer_report = self._decode_report(peer_fin)
        if peer_report is not None:
            report = peer_report
        return peer_fin, report

    def disconnect(self) -> Optional[dict[str, Any]]:
        if not self.connected:
            return None
        fin_seq = self.next_seq_num
        peer_fin, report = self._wait_for_peer_fin(fin_seq)
        final_ack = self._make_packet(seq_num=fin_seq + 1, ack_num=peer_fin.seq_num + 1, flags=ACK, window=65535)
        self._transmit(final_ack, apply_impairments=False, log_events=False)

        if report is not None and self.stats is not None and self.stats.end_time is None:
            self.stats.end_time = time.monotonic()

        deadline = time.monotonic() + max(0.001, TIME_WAIT_MULTIPLIER * self.rto.get_rto())
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            incoming = self._receive_packet(remaining)
            if incoming is None:
                break
            candidate_report = self._decode_report(incoming)
            if candidate_report is not None:
                report = candidate_report
                if self.stats is not None and self.stats.end_time is None:
                    self.stats.end_time = time.monotonic()
            if incoming.flags & FIN:
                repeated_ack = self._make_packet(
                    seq_num=fin_seq + 1,
                    ack_num=incoming.seq_num + 1,
                    flags=ACK,
                    window=65535,
                )
                self._transmit(repeated_ack, apply_impairments=False, log_events=False)

        self.connected = False
        print("[CONN] FIN -> ACK -> FIN -> ACK (TIME_WAIT -> CLOSED)")
        return report

    @staticmethod
    def _read_file(filename: str) -> tuple[bytes, str]:
        with open(filename, "rb") as file_handle:
            data = file_handle.read()
        return data, hashlib.sha256(data).hexdigest()

    @staticmethod
    def _split_file(data: bytes) -> list[bytes]:
        return [data[index:index + MSS] for index in range(0, len(data), MSS)]

    def _wait_for_ack(self, expected_ack: int, timeout: float) -> Optional[Packet]:
        deadline = time.monotonic() + max(0.0, timeout)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            packet = self._receive_packet(remaining)
            if packet is None:
                return None
            if (packet.flags & ACK) and packet.ack_num == expected_ack:
                return packet

    def _send_stop_and_wait(self, chunks: list[bytes]) -> None:
        assert self.stats is not None
        for chunk in chunks:
            seq = self.next_seq_num
            packet = self._make_packet(seq_num=seq, ack_num=0, flags=DATA, window=65535, payload=chunk)
            encoded = encode_packet(packet)
            acknowledged = False

            for attempt in range(self.max_data_retries + 1):
                sent_at = time.monotonic()
                is_retransmission = attempt > 0
                if is_retransmission:
                    print(f"[RETRANSMIT] Seq #{seq}")
                self._transmit(
                    packet,
                    encoded=encoded,
                    count_as_data=True,
                    is_retransmit=is_retransmission,
                    apply_impairments=True,
                    log_events=True,
                )
                response = self._wait_for_ack(seq + 1, self.rto.get_rto())
                if response is None:
                    self.stats.timeouts += 1
                    print(f"[TIMEOUT] Seq #{seq} (RTO = {self.rto.get_rto_ms():.1f} ms)")
                    self.rto.on_timeout()
                    continue
                if attempt == 0:
                    sample = time.monotonic() - sent_at
                    if sample > 0:
                        self.rto.update(sample)
                self.remote_window = response.window
                print(f"[ACK] Seq #{seq} confirmed")
                acknowledged = True
                break

            if not acknowledged:
                raise ConnectionError(f"Maximum retries exceeded for Seq #{seq}")
            self.next_seq_num += 1
            self.send_base = self.next_seq_num

    def _send_raw_mode(self, chunks: list[bytes]) -> None:
        for chunk in chunks:
            packet = self._make_packet(seq_num=self.next_seq_num, ack_num=0, flags=DATA, window=65535, payload=chunk)
            self._transmit(packet, count_as_data=True, apply_impairments=True, log_events=True)
            self.next_seq_num += 1

    def _gbn_window_packets(self, next_chunk_size: int) -> int:
        window_bytes = min(float(self.congestion.get_cwnd()), float(max(0, self.remote_window)))
        packets = int(window_bytes // MSS)
        if packets == 0 and next_chunk_size > 0 and window_bytes >= next_chunk_size:
            return 1
        return packets

    def _send_gbn(self, chunks: list[bytes]) -> None:
        assert self.stats is not None
        outstanding: dict[int, OutstandingPacket] = {}
        next_chunk_index = 0
        self.send_base = self.next_seq_num
        timer_start: Optional[float] = None

        while outstanding or next_chunk_index < len(chunks):
            next_size = len(chunks[next_chunk_index]) if next_chunk_index < len(chunks) else 0
            max_packets = self._gbn_window_packets(next_size) if next_chunk_index < len(chunks) else 0

            while next_chunk_index < len(chunks) and len(outstanding) < max_packets:
                chunk = chunks[next_chunk_index]
                seq = self.next_seq_num
                packet = self._make_packet(seq_num=seq, ack_num=0, flags=DATA, window=65535, payload=chunk)
                encoded = encode_packet(packet)
                sent_at = time.monotonic()
                self._transmit(packet, encoded=encoded, count_as_data=True, apply_impairments=True, log_events=True)
                outstanding[seq] = OutstandingPacket(
                    packet=packet,
                    encoded=encoded,
                    payload_size=len(chunk),
                    sent_at=sent_at,
                )
                if timer_start is None:
                    timer_start = sent_at
                self.next_seq_num += 1
                next_chunk_index += 1

            if not outstanding:
                if next_chunk_index < len(chunks):
                    if self.flow_control and self.remote_window < (next_size or MSS):
                        print("[FLOW] Receiver advertised rwnd = 0 -> pausing data transmission")
                        print("[FLOW] Sending Zero Window Probe...")
                        probe = self._make_packet(seq_num=self.next_seq_num, ack_num=self.send_base,
                                                  flags=ACK, window=65535, payload=b"ZWP")
                        self._transmit(probe, apply_impairments=False, log_events=False)
                        response = self._receive_packet(0.5)
                        if response is not None and (response.flags & ACK):
                            self.remote_window = response.window
                            if self.remote_window > 0:
                                print(f"[FLOW] Receiver advertised rwnd = {self.remote_window} -> resuming transmission")
                        continue
                    raise ConnectionError("Receiver advertised an insufficient window")
                break

            if timer_start is None:
                timer_start = time.monotonic()
            remaining = self.rto.get_rto() - (time.monotonic() - timer_start)
            response = None if remaining <= 0 else self._receive_packet(remaining)

            if response is None:
                self.stats.timeouts += 1
                seqs = sorted(outstanding)
                first_seq, last_seq = seqs[0], seqs[-1]
                exhausted = [seq for seq in seqs if outstanding[seq].transmissions > self.max_data_retries]
                if exhausted:
                    raise ConnectionError(f"Maximum Go-Back-N retries exceeded for Seq #{exhausted[0]}")
                self.congestion.on_timeout()
                if self.cc_algorithm == "reno":
                    pass
                self._record_congestion()
                self.rto.on_timeout()
                print(
                    f"[TIMEOUT] Seq #{first_seq} -> "
                    f"[RETRANSMIT] Window Seq #{first_seq}..#{last_seq} (cwnd reset to 1 MSS)"
                )
                for seq in seqs:
                    item = outstanding[seq]
                    self._transmit(
                        item.packet,
                        encoded=item.encoded,
                        count_as_data=True,
                        is_retransmit=True,
                        apply_impairments=True,
                        log_events=True,
                    )
                    item.retransmitted = True
                    item.transmissions += 1
                    item.sent_at = time.monotonic()
                timer_start = time.monotonic()
                continue

            if not (response.flags & ACK):
                continue

            self.remote_window = response.window
            ack_num = response.ack_num

            if self.send_base < ack_num <= self.next_seq_num:
                newly_acked = [seq for seq in sorted(outstanding) if seq < ack_num]
                if not newly_acked:
                    continue
                if len(newly_acked) == 1:
                    item = outstanding[newly_acked[0]]
                    if not item.retransmitted:
                        sample = time.monotonic() - item.sent_at
                        if sample > 0:
                            self.rto.update(sample)
                for seq in newly_acked:
                    del outstanding[seq]
                self.send_base = ack_num
                self.congestion.on_new_ack()
                self._record_congestion()
                timer_start = time.monotonic() if outstanding else None

            elif ack_num == self.send_base and outstanding:
                triggered = self.congestion.on_duplicate_ack()
                if triggered and self.cc_algorithm == "tahoe":
                    self.congestion.cwnd = float(MSS)
                    from congestion import CongestionState
                    self.congestion.state = CongestionState.SLOW_START
                self._record_congestion()
                if triggered and self.send_base in outstanding:
                    item = outstanding[self.send_base]
                    print(
                        f"[FAST_RTX] 3 dup ACKs for Seq #{self.send_base} -> "
                        f"[RETRANSMIT] Seq #{self.send_base} "
                        f"(ssthresh={self.congestion.get_ssthresh() / MSS:.1f} MSS, "
                        f"cwnd={self.congestion.get_cwnd() / MSS:.1f} MSS)"
                    )
                    self._transmit(
                        item.packet,
                        encoded=item.encoded,
                        count_as_data=True,
                        is_retransmit=True,
                        apply_impairments=True,
                        log_events=True,
                    )
                    self.stats.fast_retransmissions += 1
                    item.retransmitted = True
                    item.transmissions += 1
                    item.sent_at = time.monotonic()

    def _send_selective_repeat(self, chunks: list[bytes]) -> None:
        """Selective Repeat: per-segment ACK tracking and independent retransmission timers."""
        assert self.stats is not None
        base = self.next_seq_num
        outstanding: dict[int, OutstandingPacket] = {}
        next_index = 0
        acked: set[int] = set()
        while next_index < len(chunks) or outstanding:
            limit = max(1, int(self.congestion.get_cwnd() // MSS))
            if self.flow_control:
                limit = min(limit, max(0, self.remote_window // MSS))
            while next_index < len(chunks) and len(outstanding) < max(0, limit):
                seq = base + next_index
                packet = self._make_packet(seq_num=seq, flags=DATA, payload=chunks[next_index])
                encoded = encode_packet(packet)
                self._transmit(packet, encoded=encoded, count_as_data=True, apply_impairments=True)
                outstanding[seq] = OutstandingPacket(packet, encoded, len(chunks[next_index]), time.monotonic())
                next_index += 1
            if not outstanding and next_index < len(chunks) and self.flow_control and self.remote_window == 0:
                print('[FLOW] Receiver advertised rwnd = 0 -> pausing data transmission')
                print('[FLOW] Sending Zero Window Probe...')
                probe = self._make_packet(ack_num=base, flags=ACK, payload=b'ZWP')
                self._transmit(probe, apply_impairments=False, log_events=False)
                response = self._receive_packet(0.5)
                if response and response.flags & ACK:
                    self.remote_window = response.window
                    if self.remote_window: print(f'[FLOW] Receiver advertised rwnd = {self.remote_window} -> resuming transmission')
                continue
            if not outstanding: continue
            response = self._receive_packet(0.02)
            if response and response.flags & ACK:
                self.remote_window = response.window
                seq = response.ack_num - 1
                if seq in outstanding:
                    item = outstanding.pop(seq)
                    if not item.retransmitted:
                        sample = time.monotonic() - item.sent_at
                        if sample > 0: self.rto.update(sample)
                    acked.add(seq)
                    self.congestion.on_new_ack(); self._record_congestion()
            now = time.monotonic()
            for seq, item in list(outstanding.items()):
                if now - item.sent_at >= self.rto.get_rto():
                    if item.transmissions > self.max_data_retries:
                        raise ConnectionError(f'Maximum Selective Repeat retries exceeded for Seq #{seq}')
                    print(f'[TIMEOUT] Seq #{seq} -> [RETRANSMIT] Only Seq #{seq}')
                    self._transmit(item.packet, encoded=item.encoded, count_as_data=True,
                                   is_retransmit=True, apply_impairments=True)
                    item.retransmitted = True; item.transmissions += 1; item.sent_at = now
                    self.stats.timeouts += 1
                    self.congestion.on_timeout(); self._record_congestion(); self.rto.on_timeout()
        self.next_seq_num = base + len(chunks)
        self.send_base = self.next_seq_num

    def _validate_final_report(
        self,
        report: Optional[dict[str, Any]],
        expected_size: int,
        expected_hash: str,
    ) -> str:
        assert self.stats is not None
        if not isinstance(report, dict):
            return "-"
        received_size = report.get("file_size")
        if received_size is None:
            received_size = report.get("received_size", report.get("bytes_received"))
        received_hash = report.get("sha256")
        if isinstance(received_size, int) and not isinstance(received_size, bool) and received_size >= 0:
            self.stats.received_unique_bytes = received_size
        return "MATCH" if received_size == expected_size and received_hash == expected_hash else "MISMATCH"

    @staticmethod
    def _validate_transfer_inputs(
        filename: str,
        mode: str,
        loss: float,
        corrupt: float,
        delay_ms: float,
        reorder: float,
    ) -> Optional[str]:
        if mode not in ("raw", "stop_and_wait", "gbn", "sr"):
            return "mode must be raw, stop_and_wait, gbn, or sr"
        for name, value in (("loss", loss), ("corrupt", corrupt), ("reorder", reorder)):
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                return f"{name} must be a probability in [0, 1]"
            if not math.isfinite(float(value)) or not 0.0 <= float(value) <= 1.0:
                return f"{name} must be a finite probability in [0, 1]"
        if isinstance(delay_ms, bool) or not isinstance(delay_ms, (int, float)):
            return "delay_ms must be a finite non-negative number"
        if not math.isfinite(float(delay_ms)) or delay_ms < 0:
            return "delay_ms must be a finite non-negative number"
        if not isinstance(filename, str) or not filename.strip():
            return "file path is empty"
        if not os.path.isfile(filename):
            return "file does not exist"
        if not os.access(filename, os.R_OK):
            return "file is not readable"
        return None

    def send_file(
        self,
        filename: str,
        mode: str,
        loss: float = 0.0,
        corrupt: float = 0.0,
        delay_ms: float = 0.0,
        reorder: float = 0.0,
    ) -> TransferStats:
        error = self._validate_transfer_inputs(filename, mode, loss, corrupt, delay_ms, reorder)
        if error is not None:
            self.stats = TransferStats(
                mode="-",
                filename=os.path.basename(filename.replace("\\", "/")) if isinstance(filename, str) else "-",
                status="INVALID_INPUT",
            )
            print(f"[INVALID_INPUT] {error}")
            return self.stats

        assert isinstance(filename, str)
        try:
            data, file_hash = self._read_file(filename)
        except OSError as exc:
            self.stats = TransferStats(
                mode="-",
                filename=os.path.basename(filename.replace("\\", "/")),
                status="INVALID_INPUT",
            )
            print(f"[INVALID_INPUT] Cannot read file: {exc}")
            return self.stats

        self.stats = TransferStats(mode=mode, filename=os.path.basename(filename), file_size=len(data))
        self.cwnd_history = []
        self._dashboard_fig = None
        self.rto.reset()
        self.congestion.reset()
        self._record_congestion()
        self.remote_window = 65535
        self.connected = False
        connect_started = time.monotonic()

        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.sock.bind(("0.0.0.0", 0))
            self.channel = Channel(loss=loss, corrupt=corrupt, delay_ms=delay_ms, reorder=reorder)
            self.connect(
                filename,
                len(data),
                file_hash,
                mode,
                channel_settings={
                    "loss": float(loss),
                    "corrupt": float(corrupt),
                    "delay_ms": float(delay_ms),
                    "reorder": float(reorder),
                },
            )
            self.stats.start_time = time.monotonic()
            chunks = self._split_file(data)
            if mode == "raw":
                self._send_raw_mode(chunks)
            elif mode == "stop_and_wait":
                self._send_stop_and_wait(chunks)
            elif mode == "sr":
                self._send_selective_repeat(chunks)
            else:
                self._send_gbn(chunks)

            if self.channel is not None and not self.channel.flush():
                raise ConnectionError("Could not flush outgoing channel queue")

            report = self.disconnect()
            if report is None:
                raise ConnectionError("Receiver did not provide a valid final report")

            self.stats.integrity = self._validate_final_report(report, len(data), file_hash)
            self.stats.status = "OK"

        except (OSError, ValueError, ConnectionError) as exc:
            if self.stats.start_time is None:
                self.stats.start_time = connect_started
            if self.stats.end_time is None:
                self.stats.end_time = time.monotonic()
            self.stats.status = "CONNECTION_ERROR"
            if self.stats.integrity == "-":
                self.stats.integrity = "-"
            print(f"[ERROR] {exc}")

        finally:
            if self.channel is not None:
                try:
                    self.channel.flush(timeout=max(2.0, float(delay_ms) / 1000.0 + 1.0))
                except Exception:
                    pass
                try:
                    self.channel.close(wait=True)
                except Exception:
                    pass
            if self.sock is not None:
                try:
                    self.sock.close()
                except OSError:
                    pass
            self.channel = None
            self.sock = None
            self.connected = False
            if self.dashboard_enabled and self._dashboard_fig is not None:
                try:
                    import matplotlib.pyplot as plt
                    self._dashboard_fig.savefig("dashboard_final.png", dpi=140)
                    plt.ioff(); plt.close(self._dashboard_fig)
                except Exception: pass

        return self.stats

    def save_plot(self, filename: str = "cwnd_plot.png") -> bool:
        if not self.cwnd_history:
            print("[ERROR] No congestion history available")
            return False
        try:
            import matplotlib.pyplot as plt
        except ImportError:
            print("[ERROR] matplotlib is not installed. Run: pip install matplotlib")
            return False

        start = self.cwnd_history[0]["time"]
        times = [entry["time"] - start for entry in self.cwnd_history]
        cwnd = [entry["cwnd"] / MSS for entry in self.cwnd_history]
        ssthresh = [entry["ssthresh"] / MSS for entry in self.cwnd_history]

        figure, axis = plt.subplots(figsize=(10, 5))
        axis.step(times, cwnd, where="post", label="cwnd")
        axis.step(times, ssthresh, where="post", linestyle="--", label="ssthresh")
        axis.set_xlabel("Time (seconds)")
        axis.set_ylabel("Window (MSS)")
        axis.set_title("TCP Reno Congestion Control")
        axis.grid(True)
        axis.legend()
        figure.tight_layout()
        figure.savefig(filename)
        plt.close(figure)
        print(f"Congestion control chart saved to {filename}")
        return True


def print_report(stats: TransferStats, estimator: Optional[RTOEstimator] = None) -> None:
    print()
    print("=" * 55)
    print(f"Mode                : {stats.mode or '-'}")
    print(f"Status              : {stats.status}")

    if stats.status == "INVALID_INPUT":
        print(f"File                : {stats.filename or '-'}")
        print("Packets Sent        : -")
        print("Completion Time     : -")
        print("Throughput          : - | Goodput: -")
        print("Final EstRTT        : - | Final RTO: -")
        print("Integrity           : -")
        print("=" * 55)
        print()
        return

    print(f"File                : {stats.filename} ({stats.file_size} bytes)")
    print(
        f"Packets Sent        : {stats.packets_sent} "
        f"(Retransmissions: {stats.retransmissions}, "
        f"FastRtx: {stats.fast_retransmissions}, "
        f"Timeouts: {stats.timeouts})"
    )
    if stats.start_time is not None and stats.end_time is not None:
        print(f"Completion Time     : {stats.completion_time():.2f} s")
    else:
        print("Completion Time     : -")

    if stats.status == "OK":
        print(f"Throughput          : {stats.throughput():.2f} KiB/s | Goodput: {stats.goodput():.2f} KiB/s")
    else:
        print("Throughput          : - | Goodput: -")

    if stats.mode == "raw" or estimator is None or estimator.get_estimated_rtt() is None:
        print("Final EstRTT        : - | Final RTO: -")
    else:
        estimated = estimator.get_estimated_rtt()
        print(f"Final EstRTT        : {estimated * 1000:.1f} ms | Final RTO: {estimator.get_rto_ms():.1f} ms")

    print(f"Integrity           : {stats.integrity}")
    print("=" * 55)
    print()


def parse_command(command: str):
    try:
        lexer = shlex.shlex(command.strip(), posix=True)
        lexer.whitespace_split = True
        lexer.escape = ""
        lexer.commenters = ""
        parts = list(lexer)
    except ValueError as exc:
        print(f"[INVALID_INPUT] {exc}")
        print_report(TransferStats(mode="-", filename="-", status="INVALID_INPUT"))
        return ("invalid",)

    if not parts:
        return None
    if parts[0] == "exit":
        if len(parts) != 1:
            print("[INVALID_INPUT] exit takes no arguments")
            print_report(TransferStats(mode="-", filename="-", status="INVALID_INPUT"))
            return ("invalid",)
        return ("exit",)
    if parts[0] == "dashboard":
        if len(parts) != 2 or parts[1] not in ("on", "off"):
            print("Usage: dashboard on|off"); return ("invalid",)
        return ("dashboard", parts[1])
    if parts[0] == "flow":
        if len(parts) != 2 or parts[1] not in ("on", "off"):
            print("Usage: flow on|off"); return ("invalid",)
        return ("flow", parts[1])
    if parts[0] == "compare_cc":
        if len(parts) != 4:
            print("Usage: compare_cc <file> <loss> <delay_ms>"); return ("invalid",)
        try:
            loss, delay = float(parts[2]), float(parts[3])
            if not 0 <= loss <= 1 or delay < 0: raise ValueError()
            return ("compare_cc", parts[1], loss, delay)
        except ValueError:
            print("[INVALID_INPUT] Invalid loss or delay"); return ("invalid",)
    if parts[0] == "plot":
        if len(parts) != 1:
            print("[INVALID_INPUT] plot takes no arguments")
            print_report(TransferStats(mode="-", filename="-", status="INVALID_INPUT"))
            return ("invalid",)
        return ("plot",)
    if parts[0] != "send":
        print("[INVALID_INPUT] Unknown command")
        print_report(TransferStats(mode="-", filename="-", status="INVALID_INPUT"))
        return ("invalid",)

    if len(parts) != 7:
        print("[INVALID_INPUT] Usage: send <file> <mode> <loss> <corrupt> <delay_ms> <reorder>")
        filename = parts[1] if len(parts) > 1 else "-"
        print_report(TransferStats(mode="-", filename=os.path.basename(filename), status="INVALID_INPUT"))
        return ("invalid",)

    filename, mode = parts[1], parts[2]
    try:
        loss = float(parts[3])
        corrupt = float(parts[4])
        delay_ms = float(parts[5])
        reorder = float(parts[6])
        error = MiniTCPSender._validate_transfer_inputs(filename, mode, loss, corrupt, delay_ms, reorder)
        if error is not None:
            raise ValueError(error)
        return ("send", filename, mode, loss, corrupt, delay_ms, reorder)
    except (ValueError, OSError) as exc:
        print(f"[INVALID_INPUT] {exc}")
        print_report(
            TransferStats(
                mode="-",
                filename=os.path.basename(filename.replace("\\", "/")),
                status="INVALID_INPUT",
            )
        )
        return ("invalid",)


def main() -> None:
    print("Mini-TCP Sender ready.")
    sender = MiniTCPSender()
    while True:
        try:
            command = input("Enter command: ")
        except (EOFError, KeyboardInterrupt):
            print("\nBye.")
            break
        parsed = parse_command(command)
        if parsed is None:
            continue
        if parsed[0] == "exit":
            print("Bye.")
            break
        if parsed[0] == "invalid":
            continue
        if parsed[0] == "plot":
            sender.save_plot()
            continue
        if parsed[0] == "dashboard":
            sender.dashboard_enabled = parsed[1] == "on"
            print("Real-time dashboard enabled." if sender.dashboard_enabled else "Real-time dashboard disabled.")
            continue
        if parsed[0] == "flow":
            sender.flow_control = parsed[1] == "on"
            print("Flow control enabled." if sender.flow_control else "Flow control disabled.")
            continue
        if parsed[0] == "compare_cc":
            filename, loss, delay = parsed[1:]
            results = {}; histories = {}
            for algorithm in ("reno", "tahoe"):
                sender.cc_algorithm = algorithm
                result = sender.send_file(filename, "gbn", loss, 0.0, delay, 0.0)
                results[algorithm] = result
                histories[algorithm] = list(sender.cwnd_history)
                print(f"{algorithm.title()} -> Completion Time: {result.completion_time():.2f} s | Goodput: {result.goodput():.2f} KiB/s")
            try:
                import matplotlib.pyplot as plt
                fig, ax = plt.subplots(figsize=(9, 5))
                for algorithm, entries in histories.items():
                    if entries:
                        t0 = entries[0]["time"]
                        ax.step([e["time"]-t0 for e in entries], [e["cwnd"]/MSS for e in entries], where="post", label=f"{algorithm.title()} cwnd")
                ax.set_xlabel("Time (seconds)"); ax.set_ylabel("cwnd (MSS)")
                ax.set_title("TCP Tahoe vs Reno"); ax.grid(True); ax.legend()
                fig.tight_layout(); fig.savefig("tahoe_vs_reno.png", dpi=140); plt.close(fig)
                print("Comparison chart saved to tahoe_vs_reno.png")
            except ImportError: print("Install matplotlib to save comparison chart.")
            sender.cc_algorithm = "reno"
            continue
        _, filename, mode, loss, corrupt, delay_ms, reorder = parsed
        stats = sender.send_file(
            filename=filename,
            mode=mode,
            loss=loss,
            corrupt=corrupt,
            delay_ms=delay_ms,
            reorder=reorder,
        )
        print_report(stats, sender.rto)


if __name__ == "__main__":
    main()