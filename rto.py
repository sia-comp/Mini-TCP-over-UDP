from dataclasses import dataclass
from typing import Optional


@dataclass
class RTOEstimator:
    initial_rto: float = 0.5
    alpha: float = 0.125
    beta: float = 0.25
    clock_granularity: float = 0.001
    estimated_rtt: Optional[float] = None
    dev_rtt: Optional[float] = None
    rto: float = 0.5
    sample_count: int = 0
    timeout_count: int = 0

    def __post_init__(self):
        if self.initial_rto <= 0:
            raise ValueError("Initial RTO must be positive")
        if not 0 < self.alpha <= 1:
            raise ValueError("Alpha must be between 0 and 1")
        if not 0 < self.beta <= 1:
            raise ValueError("Beta must be between 0 and 1")
        if self.clock_granularity <= 0:
            raise ValueError("Clock granularity must be positive")
        self.rto = self.initial_rto

    def update(self, sample_rtt: float, retransmitted: bool = False) -> bool:
        if sample_rtt <= 0:
            raise ValueError("SampleRTT must be positive")
        if retransmitted:
            return False

        if self.estimated_rtt is None:
            self.estimated_rtt = sample_rtt
            self.dev_rtt = sample_rtt / 2
        else:
            old_estimated_rtt = self.estimated_rtt
            self.estimated_rtt = (1 - self.alpha) * old_estimated_rtt + self.alpha * sample_rtt
            self.dev_rtt = (1 - self.beta) * self.dev_rtt + self.beta * abs(sample_rtt - old_estimated_rtt)

        self.rto = max(self.clock_granularity, self.estimated_rtt + 4 * self.dev_rtt)
        self.sample_count += 1
        self.timeout_count = 0
        return True

    def on_timeout(self) -> float:
        self.rto *= 2
        self.timeout_count += 1
        return self.rto

    def get_rto(self) -> float:
        return self.rto

    def get_rto_ms(self) -> float:
        return self.rto * 1000

    def get_estimated_rtt(self) -> Optional[float]:
        return self.estimated_rtt

    def get_dev_rtt(self) -> Optional[float]:
        return self.dev_rtt

    def reset(self):
        self.estimated_rtt = None
        self.dev_rtt = None
        self.rto = self.initial_rto
        self.sample_count = 0
        self.timeout_count = 0

    def __str__(self):
        if self.estimated_rtt is None:
            estimated = "N/A"
            deviation = "N/A"
        else:
            estimated = f"{self.estimated_rtt * 1000:.2f} ms"
            deviation = f"{self.dev_rtt * 1000:.2f} ms"
        return f"RTOEstimator(EstimatedRTT={estimated}, DevRTT={deviation}, RTO={self.get_rto_ms():.2f} ms)"