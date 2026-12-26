from __future__ import annotations
import hashlib
import json
import secrets
import socket
import time
from pathlib import Path
from channel import Channel
from protocol import ACK, DATA, FIN, MSS, SYN, Packet, decode_packet, encode_packet
from typing import Optional
from dataclasses import dataclass

HOST, PORT = '0.0.0.0', 9000
MAX_CONTROL_RETRIES = 5
TIME_WAIT_SECONDS = 1.0

@dataclass
class Session:
    peer: tuple
    filename: str
    expected_size: int
    expected_hash: str
    mode: str
    expected_seq: int
    base_seq: int
    bytes_written: int = 0

class MiniTCPReceiver:
    def __init__(self, host: str = HOST, port: int = PORT, output_dir: str = '.'):
        self.host, self.port = host, port
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.sock: socket.socket | None = None
        self.reply_channel: Channel | None = None
        self.peer = None
        self.mode = 'gbn'
        self.expected = 0
        self.data_by_seq: dict[int, bytes] = {}
        self.file_name = 'received.bin'
        self.expected_size = 0
        self.expected_hash = ''
        self.return_delay_ms = 0.0
        self.last_synack: bytes | None = None
        self.last_ack: bytes | None = None
        self.sr_buffer: dict[int, bytes] = {}
        self.flow_capacity = 4096
        self.flow_queued = 0
        self.read_delay_ms = 10.0
        self.last_drain = time.monotonic()
        self.session: Optional[Session] = None
        self.file_handle = None

    def _send(self, packet: Packet, *, delayed=True):
        assert self.sock is not None and self.peer is not None
        raw = encode_packet(packet)
        if self.reply_channel is not None:
            self.reply_channel.send(raw, self.sock, self.peer, apply_impairments=delayed)
        else:
            self.sock.sendto(raw, self.peer)

    def _send_ack(self, ack_num_or_peer, ack_num: Optional[int] = None, window: Optional[int] = None):
        if ack_num is None:
            ack_num = ack_num_or_peer

        if not isinstance(ack_num, int):
            raise TypeError("ack_num must be an integer")

        advertised = (max(0, self.flow_capacity - self.flow_queued) if window is None else window)
        p = Packet(
            seq_num=0,
            ack_num=ack_num,
            flags=ACK,
            window=advertised
        )
        self.last_ack = encode_packet(p)
        self._send(p)

    def _safe_output_path(self) -> Path:
        name = Path(self.file_name.replace('\\', '/')).name
        if not name or name in ('.', '..'):
            name = 'received.bin'
        path = self.output_dir / ('recv_' + name)
        if path.exists():
            stem, suffix, i = path.stem, path.suffix, 1
            while (self.output_dir / f'{stem}_{i}{suffix}').exists(): i += 1
            path = self.output_dir / f'{stem}_{i}{suffix}'
        return path

    def _receive_open(self, first: Packet, peer):
        self.peer = peer
        try:
            meta = json.loads(first.payload.decode('utf-8'))
            if meta.get('type') != 'OPEN': raise ValueError('missing OPEN metadata')
            self.file_name = str(meta.get('filename') or 'received.bin')
            self.expected_size = int(meta.get('file_size', 0))
            if self.expected_size < 0: raise ValueError('negative file size')
            self.expected_hash = str(meta.get('sha256') or '')
            self.mode = str(meta.get('mode', 'gbn'))
            if self.mode not in ('raw', 'stop_and_wait', 'gbn', 'sr'): raise ValueError('unsupported mode')
            flow = meta.get('flow_control', {})
            self.flow_enabled = bool(flow.get('enabled', False))
            self.flow_capacity = max(MSS, int(flow.get('buffer_bytes', 4096))) if self.flow_enabled else 0x7FFFFFFF
            self.read_delay_ms = max(0.0, float(flow.get('read_delay_ms', 10.0)))
            self.flow_queued = 0
            self.sr_buffer.clear()
            self.last_drain = time.monotonic()
            self.return_delay_ms = max(0.0, float(meta.get('return_delay_ms', 0.0)))
        except (ValueError, TypeError, json.JSONDecodeError) as exc:
            print(f'[CONN] Invalid OPEN metadata: {exc}')
            return False
        self.data_by_seq.clear()
        self.expected = first.seq_num + 1
        self.reply_channel = Channel(delay_ms=self.return_delay_ms)
        isn = secrets.randbits(31)
        synack = Packet(seq_num=isn, ack_num=first.seq_num + 1, flags=SYN | ACK, window=65535)
        self.last_synack = encode_packet(synack)
        self._send(synack)
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            try:
                self.sock.settimeout(max(.01, deadline-time.monotonic()))
                raw, source = self.sock.recvfrom(65535)
            except TimeoutError:
                break
            if source != self.peer: continue
            try: p = decode_packet(raw)
            except ValueError: continue
            if p.flags & ACK and p.ack_num == isn + 1:
                print('[CONN] SYN -> SYN-ACK -> ACK (ESTABLISHED)')
                return True
            if p.flags & SYN:
                self._send(synack)
        print('[CONN] Handshake timed out')
        self._close_channel()
        return False

    def _process_data(self, raw: bytes):
        try:
            p = decode_packet(raw)
        except ValueError:
            print('[CKSUM_ERR] corrupted packet discarded')
            return
        if (p.flags & ACK) and p.payload == b'ZWP':
            # The application has consumed queued bytes; advertise the reopened window.
            self.flow_queued = 0
            self.last_drain = time.monotonic()
            self._send_ack(self.expected, window=self.flow_capacity)
            return
        if not (p.flags & DATA): return
        # Simulate the receiver application consuming buffered bytes slowly.
        now = time.monotonic()
        if self.read_delay_ms and now - self.last_drain >= self.read_delay_ms / 1000.0:
            self.flow_queued = 0
            self.last_drain = now
        if self.mode == 'raw':
            self.data_by_seq.setdefault(p.seq_num, p.payload)
            return
        if self.mode == 'sr':
            if p.seq_num not in self.data_by_seq and p.seq_num not in self.sr_buffer:
                if self.flow_queued + len(p.payload) <= self.flow_capacity:
                    self.sr_buffer[p.seq_num] = p.payload
                    self.flow_queued += len(p.payload)
            # Selective ACK: ACK number identifies this packet, not cumulative base.
            if p.seq_num in self.sr_buffer or p.seq_num in self.data_by_seq:
                self._send_ack(p.seq_num + 1)
            else:
                self._send_ack(self.expected)
            while self.expected in self.sr_buffer:
                self.data_by_seq[self.expected] = self.sr_buffer.pop(self.expected)
                self.expected += 1
            return
        if p.seq_num in self.data_by_seq:
            print(f'[DUPLICATE] Seq #{p.seq_num} ignored')
            self._send_ack(self.expected)
            return
        if self.flow_queued + len(p.payload) > self.flow_capacity:
            self._send_ack(self.expected, window=0)
            return
        if p.seq_num == self.expected:
            self.data_by_seq[p.seq_num] = p.payload
            self.expected += 1
            self.flow_queued += len(p.payload)
            self._send_ack(self.expected)
        elif p.seq_num > self.expected:
            print(f'[OUT_OF_ORDER] Expected Seq #{self.expected}, got #{p.seq_num} -> discarded, resent ACK')
            self._send_ack(self.expected)
        else:
            self._send_ack(self.expected)

    def _handle_data(self, packet: Packet, peer):
        if self.session is None:
            raise RuntimeError("No active session")

        if not (packet.flags & DATA):
            return

        expected = self.session.expected_seq
        if packet.seq_num == expected:
            self.file_handle.write(packet.payload)
            self.session.bytes_written += len(packet.payload)
            self.session.expected_seq += 1
        else:
            pass
        self._send_ack(peer, self.session.expected_seq)

    def _finalize(self):
        # Raw UDP keeps every valid chunk that arrived, in sequence order; gaps are not padded.
        ordered = b''.join(self.data_by_seq[k] for k in sorted(self.data_by_seq))
        path = self._safe_output_path()
        path.write_bytes(ordered)
        digest = hashlib.sha256(ordered).hexdigest()
        missing = max(0, (self.expected_size + MSS - 1)//MSS - len(self.data_by_seq))
        print(f'Saved {path.name} ({len(ordered)} bytes' + (f' - missing {missing} packets' if missing else '') + ')')
        return {'file_size': len(ordered), 'sha256': digest, 'filename': path.name}

    def _teardown(self, fin: Packet):
        report = self._finalize()
        # ACK sender FIN, then send our FIN carrying the integrity report.
        self._send(Packet(seq_num=0, ack_num=fin.seq_num+1, flags=ACK, window=65535))
        my_fin_seq = secrets.randbits(31)
        fin_payload = json.dumps(report, separators=(',', ':')).encode()
        my_fin = Packet(seq_num=my_fin_seq, ack_num=0, flags=FIN, window=65535, payload=fin_payload)
        self._send(my_fin)
        deadline = time.monotonic() + 5.0
        got_final_ack = False
        while time.monotonic() < deadline:
            try:
                self.sock.settimeout(max(.01, deadline-time.monotonic()))
                raw, source = self.sock.recvfrom(65535)
            except TimeoutError: break
            if source != self.peer: continue
            try: p = decode_packet(raw)
            except ValueError: continue
            if p.flags & ACK and p.ack_num == my_fin_seq + 1:
                got_final_ack = True
                break
            if p.flags & FIN:
                self._send(Packet(seq_num=0, ack_num=p.seq_num+1, flags=ACK, window=65535))
        # TIME_WAIT: answer retransmitted FINs with the same ACK.
        end = time.monotonic() + TIME_WAIT_SECONDS
        while time.monotonic() < end:
            try:
                self.sock.settimeout(max(.01, end-time.monotonic()))
                raw, source = self.sock.recvfrom(65535)
            except TimeoutError: break
            if source != self.peer: continue
            try: p = decode_packet(raw)
            except ValueError: continue
            if p.flags & FIN:
                self._send(Packet(seq_num=0, ack_num=p.seq_num+1, flags=ACK, window=65535))
        print('[CONN] FIN / ACK / FIN / ACK (TIME_WAIT -> CLOSED)')
        return got_final_ack

    def _close_channel(self):
        if self.reply_channel:
            try: self.reply_channel.close(wait=True)
            except Exception: pass
            self.reply_channel = None

    def serve_forever(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((self.host, self.port))
        print(f'Mini-TCP Receiver ready on port {self.port}.')
        try:
            while True:
                raw, peer = self.sock.recvfrom(65535)
                try: p = decode_packet(raw)
                except ValueError:
                    print('[CKSUM_ERR] Invalid control/data packet discarded')
                    continue
                if p.flags & SYN:
                    self._close_channel()
                    if not self._receive_open(p, peer): continue
                    while True:
                        try:
                            self.sock.settimeout(None)
                            raw, source = self.sock.recvfrom(65535)
                        except OSError: break
                        if source != self.peer: continue
                        try: incoming = decode_packet(raw)
                        except ValueError:
                            print('[CKSUM_ERR] corrupted packet discarded')
                            continue
                        if incoming.flags & DATA or ((incoming.flags & ACK) and incoming.payload == b'ZWP'):
                            self._process_data(raw)
                        elif incoming.flags & FIN:
                            self._teardown(incoming)
                            break
                    self._close_channel()
                    self.sock.settimeout(None)
        except KeyboardInterrupt:
            print('\nReceiver stopped.')
        finally:
            self._close_channel()
            if self.sock: self.sock.close()

def main():
    MiniTCPReceiver().serve_forever()

if __name__ == '__main__': main()
