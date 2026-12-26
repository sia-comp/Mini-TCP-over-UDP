"""Deterministic unit tests for the receiver's packet/file handling."""
import hashlib
import json
import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from protocol import ACK, DATA, FIN, SYN, Packet, encode_packet, decode_packet
from receiver import MiniTCPReceiver, Session


class ReceiverUnitTests(unittest.TestCase):
    def test_header_round_trip_and_checksum_rejection(self):
        packet = Packet(seq_num=123, ack_num=456, flags=DATA, window=65535, payload=b"abc")
        wire = encode_packet(packet)
        self.assertEqual(decode_packet(wire).payload, b"abc")
        damaged = bytearray(wire)
        damaged[-1] ^= 1
        with self.assertRaises(ValueError):
            decode_packet(bytes(damaged))

    def test_in_order_only_once_and_cumulative_ack(self):
        with tempfile.TemporaryDirectory() as tmp:
            receiver = MiniTCPReceiver(output_dir=tmp)
            receiver.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            receiver.session = Session(peer=("127.0.0.1", 9999), filename="x.bin",
                                       expected_size=6, expected_hash="0" * 64,
                                       mode="gbn", expected_seq=10, base_seq=10)
            path = Path(tmp) / "out.bin"
            receiver.file_handle = open(path, "wb")
            sent = []
            receiver._send_ack = lambda addr, ack: sent.append(ack)
            peer = receiver.session.peer
            receiver._handle_data(Packet(seq_num=11, flags=DATA, payload=b"bad"), peer)
            self.assertEqual(receiver.session.bytes_written, 0)
            receiver._handle_data(Packet(seq_num=10, flags=DATA, payload=b"abc"), peer)
            receiver._handle_data(Packet(seq_num=10, flags=DATA, payload=b"abc"), peer)
            receiver._handle_data(Packet(seq_num=11, flags=DATA, payload=b"def"), peer)
            receiver.file_handle.close()
            receiver.file_handle = None
            self.assertEqual(path.read_bytes(), b"abcdef")
            self.assertEqual(sent, [10, 11, 11, 12])
            receiver.sock.close()

    def test_empty_file_hash_is_sha256_empty(self):
        self.assertEqual(hashlib.sha256(b"").hexdigest(),
                         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")


if __name__ == "__main__":
    unittest.main(verbosity=2)
