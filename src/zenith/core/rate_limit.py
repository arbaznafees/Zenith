"""Stateful Velocity and Cumulative Spend Circuit Breakers for Zenith."""

import threading
import time
from collections import defaultdict, deque
from typing import Dict, Optional, Tuple

from zenith.policies.schema import RateLimitConfig


class VelocityCircuitBreaker:
    """Thread-safe sliding-window tracker enforcing invocation rate limits and cumulative financial spend."""

    def __init__(self):
        # tool_name -> deque of invocation timestamps (last 60s)
        self._call_windows: Dict[str, deque] = defaultdict(deque)
        # tool_name -> deque of (timestamp, value) tuples (last 3600s)
        self._value_windows: Dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def check_and_record(
        self,
        tool_name: str,
        metric_value: Optional[float],
        config: RateLimitConfig,
    ) -> Optional[str]:
        """Verify frequency and cumulative spend against sliding windows.
        
        Returns:
            None if action is permitted and recorded.
            Error message if circuit breaker tripped.
        """
        now = time.time()

        with self._lock:
            # 1. Frequency limit check (1-minute sliding window)
            if config.max_calls_per_minute is not None:
                calls = self._call_windows[tool_name]
                cutoff_calls = now - 60.0
                while calls and calls[0] < cutoff_calls:
                    calls.popleft()

                if len(calls) >= config.max_calls_per_minute:
                    return (
                        f"Velocity Circuit Breaker tripped: Tool '{tool_name}' exceeded "
                        f"frequency limit of {config.max_calls_per_minute} calls/min."
                    )

            # 2. Cumulative financial spend check (1-hour sliding window)
            if config.max_value_per_hour is not None and metric_value is not None:
                spends = self._value_windows[tool_name]
                cutoff_spend = now - 3600.0
                while spends and spends[0][0] < cutoff_spend:
                    spends.popleft()

                current_spend = sum(val for _, val in spends)
                if current_spend + metric_value > config.max_value_per_hour:
                    return (
                        f"Velocity Circuit Breaker tripped: Tool '{tool_name}' cumulative spend "
                        f"(${current_spend + metric_value:,.2f}) exceeds hourly ceiling of "
                        f"${config.max_value_per_hour:,.2f}."
                    )

            # Record invocation under lock
            if config.max_calls_per_minute is not None:
                self._call_windows[tool_name].append(now)

            if config.max_value_per_hour is not None and metric_value is not None:
                self._value_windows[tool_name].append((now, float(metric_value)))

        return None

    def reset(self) -> None:
        """Reset internal windows (for tests and session restarts)."""
        with self._lock:
            self._call_windows.clear()
            self._value_windows.clear()
