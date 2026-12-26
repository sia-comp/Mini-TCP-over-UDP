from __future__ import annotations
import heapq
import math
import random
import socket
import threading
import time
from dataclasses import asdict, dataclass
from typing import Any, Optional, Tuple

Address = Tuple[str, int]


@dataclass
class ChannelStats:
    attempted: int = 0
    delivered: int = 0
    lost: int = 0
    corrupted: int = 0
    delayed: int = 0
    reordered: int = 0
    send_errors: int = 0


@dataclass(frozen=True)
class SendOutcome:
    accepted: bool
    dropped: bool = False
    corrupted: bool = False
    delayed: bool = False
    reordered: bool = False


class Channel:
    def __init__(
        self,
        loss: float = 0.0,
        corrupt: float = 0.0,
        delay_ms: float = 0.0,
        reorder: float = 0.0,
        seed: Optional[int] = None,
    ) -> None:
        self._validate_probability("loss", loss)
        self._validate_probability("corrupt", corrupt)
        self._validate_probability("reorder", reorder)
        if isinstance(delay_ms, bool) or not isinstance(delay_ms, (int, float)):
            raise ValueError("delay_ms must be a finite non-negative number")
        if not math.isfinite(float(delay_ms)) or delay_ms < 0:
            raise ValueError("delay_ms must be a finite non-negative number")

        self.loss = float(loss)
        self.corrupt = float(corrupt)
        self.delay_ms = float(delay_ms)
        self.reorder = float(reorder)
        self._rng = random.Random(seed)
        self._stats = ChannelStats()
        self._last_error: Optional[str] = None
        self._condition = threading.Condition()
        self._queue: list[tuple[float, int, bytes, socket.socket, Address]] = []
        self._sequence = 0
        self._in_flight = 0
        self._closed = False
        self._worker = threading.Thread(target=self._worker_loop, name="MiniTCPChannel", daemon=True)
        self._worker.start()

    @staticmethod
    def _validate_probability(name: str, value: float) -> None:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"{name} must be a finite probability in [0, 1]")
        if not math.isfinite(float(value)) or not 0.0 <= float(value) <= 1.0:
            raise ValueError(f"{name} must be a finite probability in [0, 1]")

    def send(
        self,
        data: bytes,
        sock: socket.socket,
        address: Address,
        apply_impairments: bool = True,
    ) -> SendOutcome:
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("data must be bytes-like")
        payload = bytes(data)
        if not payload:
            raise ValueError("UDP datagram cannot be empty")
        if sock is None:
            raise ValueError("sock cannot be None")
        if (
            not isinstance(address, tuple)
            or len(address) != 2
            or not isinstance(address[0], str)
            or not isinstance(address[1], int)
        ):
            raise ValueError("address must be an (IPv4 host, port) tuple")

        if not apply_impairments:
            with self._condition:
                if self._closed:
                    return SendOutcome(accepted=False)
                self._stats.attempted += 1
            try:
                sock.sendto(payload, address)
            except OSError as exc:
                with self._condition:
                    self._stats.send_errors += 1
                    self._last_error = str(exc)
                return SendOutcome(accepted=False)
            with self._condition:
                self._stats.delivered += 1
            return SendOutcome(accepted=True)

        with self._condition:
            if self._closed:
                return SendOutcome(accepted=False)
            self._stats.attempted += 1

            if self._rng.random() < self.loss:
                self._stats.lost += 1
                return SendOutcome(accepted=True, dropped=True)

            was_corrupted = self._rng.random() < self.corrupt
            if was_corrupted:
                mutable = bytearray(payload)
                index = self._rng.randrange(len(mutable))
                bit = 1 << self._rng.randrange(8)
                mutable[index] ^= bit
                payload = bytes(mutable)
                self._stats.corrupted += 1

            base_delay = self.delay_ms / 1000.0
            was_reordered = self._rng.random() < self.reorder
            extra_delay = max(base_delay, 0.005) if was_reordered else 0.0
            total_delay = base_delay + extra_delay
            was_delayed = total_delay > 0.0

            if was_delayed:
                self._stats.delayed += 1
            if was_reordered:
                self._stats.reordered += 1

            self._sequence += 1
            due_time = time.monotonic() + total_delay
            heapq.heappush(self._queue, (due_time, self._sequence, payload, sock, address))
            self._condition.notify_all()

        return SendOutcome(
            accepted=True,
            dropped=False,
            corrupted=was_corrupted,
            delayed=was_delayed,
            reordered=was_reordered,
        )

    def _worker_loop(self) -> None:
        while True:
            with self._condition:
                while True:
                    if self._closed and not self._queue and self._in_flight == 0:
                        return
                    if not self._queue:
                        self._condition.wait()
                        continue
                    due_time = self._queue[0][0]
                    remaining = due_time - time.monotonic()
                    if remaining > 0:
                        self._condition.wait(timeout=remaining)
                        continue
                    _, _, data, sock, address = heapq.heappop(self._queue)
                    self._in_flight += 1
                    break

            try:
                sock.sendto(data, address)
            except OSError as exc:
                with self._condition:
                    self._stats.send_errors += 1
                    self._last_error = str(exc)
            else:
                with self._condition:
                    self._stats.delivered += 1
            finally:
                with self._condition:
                    self._in_flight -= 1
                    self._condition.notify_all()

    def flush(self, timeout: Optional[float] = None) -> bool:
        if timeout is not None:
            if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
                raise ValueError("timeout must be None or a non-negative number")
            if not math.isfinite(float(timeout)) or timeout < 0:
                raise ValueError("timeout must be None or a non-negative number")
            deadline = time.monotonic() + float(timeout)
        else:
            deadline = None

        with self._condition:
            while self._queue or self._in_flight:
                if deadline is None:
                    self._condition.wait()
                    continue
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._condition.wait(timeout=remaining)
            return True

    def get_stats(self) -> dict[str, Any]:
        with self._condition:
            result = asdict(self._stats)
            result["last_error"] = self._last_error
            return result

    def reset_stats(self) -> None:
        with self._condition:
            self._stats = ChannelStats()
            self._last_error = None

    def close(self, wait: bool = True) -> None:
        if wait:
            self.flush()
        with self._condition:
            if self._closed:
                return
            self._closed = True
            self._condition.notify_all()
        if wait and self._worker.is_alive():
            self._worker.join()

    def __enter__(self) -> "Channel":
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.close(wait=True)