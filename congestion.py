from dataclasses import dataclass
from enum import Enum
from typing import Optional
from protocol import MSS


class CongestionState(Enum):
    SLOW_START = "slow_start"
    CONGESTION_AVOIDANCE = "congestion_avoidance"
    FAST_RECOVERY = "fast_recovery"


@dataclass
class CongestionController:
    initial_cwnd: int = MSS
    initial_ssthresh: int = 16 * MSS
    cwnd: float = 0
    ssthresh: float = 0
    state: CongestionState = CongestionState.SLOW_START
    duplicate_acks: int = 0
    fast_retransmit_triggered: bool = False

    def __post_init__(self):
        if self.initial_cwnd <= 0:
            raise ValueError("Initial cwnd must be positive")
        if self.initial_ssthresh <= 0:
            raise ValueError("Initial ssthresh must be positive")
        self.cwnd = float(self.initial_cwnd)
        self.ssthresh = float(self.initial_ssthresh)

    def on_new_ack(self) -> None:
        self.duplicate_acks = 0
        self.fast_retransmit_triggered = False

        if self.state == CongestionState.SLOW_START:
            self.cwnd += MSS
            if self.cwnd >= self.ssthresh:
                self.state = CongestionState.CONGESTION_AVOIDANCE
        elif self.state == CongestionState.CONGESTION_AVOIDANCE:
            self.cwnd += (MSS * MSS) / self.cwnd
        elif self.state == CongestionState.FAST_RECOVERY:
            self.cwnd = self.ssthresh
            self.state = CongestionState.CONGESTION_AVOIDANCE

    def on_duplicate_ack(self) -> bool:
        self.duplicate_acks += 1

        if self.state == CongestionState.FAST_RECOVERY:
            self.cwnd += MSS
            return False

        if self.duplicate_acks == 3:
            self.ssthresh = max(self.cwnd // 2, MSS)
            self.cwnd = self.ssthresh + (3 * MSS)
            self.state = CongestionState.FAST_RECOVERY
            self.fast_retransmit_triggered = True
            return True

        return False

    def on_timeout(self) -> None:
        self.ssthresh = max(self.cwnd // 2, MSS)
        self.cwnd = float(MSS)
        self.state = CongestionState.SLOW_START
        self.duplicate_acks = 0
        self.fast_retransmit_triggered = False

    def get_cwnd(self) -> float:
        return self.cwnd

    def get_ssthresh(self) -> float:
        return self.ssthresh

    def get_state(self) -> CongestionState:
        return self.state

    def get_window_packets(self) -> int:
        return max(1, int(self.cwnd // MSS))

    def reset(self) -> None:
        self.cwnd = float(self.initial_cwnd)
        self.ssthresh = float(self.initial_ssthresh)
        self.state = CongestionState.SLOW_START
        self.duplicate_acks = 0
        self.fast_retransmit_triggered = False

    def get_status(self) -> dict:
        return {
            "cwnd": self.cwnd,
            "ssthresh": self.ssthresh,
            "state": self.state.value,
            "duplicate_acks": self.duplicate_acks,
            "window_packets": self.get_window_packets(),
        }
