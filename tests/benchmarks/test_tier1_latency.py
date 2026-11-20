"""Latency benchmark for Tier 1 Deterministic Policy Evaluation."""

import time
import pytest
from zenith.core.context import TaskContext
from zenith.core.engine import PolicyEngine
from zenith.core.types import Decision
from zenith.policies.loader import PolicyLoader

BENCHMARK_POLICY = """
version: "1.0"
policy_id: "benchmark-policy"
default_action: "BLOCK"
audit_log: "disabled"

tools:
  fast_tool:
    mode: "deterministic"
    tier1:
      rules:
        - id: "check-amount"
          condition: "args.amount <= 1000 and args.currency == 'USD'"
          action: "ALLOW"
          on_violation: "BLOCK"
          message: "Condition failed"
"""


def test_tier1_evaluation_latency():
    policy = PolicyLoader.load_from_yaml_string(BENCHMARK_POLICY)
    engine = PolicyEngine(policy)
    args = {"amount": 500, "currency": "USD"}

    iterations = 2000
    latencies = []

    with TaskContext(task_id="bench_1", goal="Benchmark test"):
        # Warmup
        for _ in range(50):
            engine.evaluate(tool_name="fast_tool", args=args)

        # Benchmark
        for _ in range(iterations):
            t0 = time.perf_counter()
            res = engine.evaluate(tool_name="fast_tool", args=args)
            t1 = time.perf_counter()
            latencies.append((t1 - t0) * 1_000_000)  # in microseconds
            assert res.decision == Decision.ALLOW

    mean_us = sum(latencies) / len(latencies)
    latencies.sort()
    p95_us = latencies[int(len(latencies) * 0.95)]
    p99_us = latencies[int(len(latencies) * 0.99)]
    max_us = latencies[-1]

    print(f"\n[BENCHMARK] Tier 1 Latency over {iterations} runs:")
    print(f"  Mean: {mean_us:.2f} µs")
    print(f"  P95:  {p95_us:.2f} µs")
    print(f"  P99:  {p99_us:.2f} µs")
    print(f"  Max:  {max_us:.2f} µs")

    # Assert budget requirements: Mean < 100 microseconds, P99 < 2000 microseconds (2ms)
    assert mean_us < 100.0, f"Mean latency {mean_us:.2f}µs exceeds 100µs budget"
    assert p99_us < 2000.0, f"P99 latency {p99_us:.2f}µs exceeds 2000µs (2ms) budget"
