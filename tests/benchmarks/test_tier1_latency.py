"""Latency benchmark for Tier 1 Deterministic Policy Evaluation."""

import os
import platform
import time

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
    p50_us = latencies[int(len(latencies) * 0.50)]
    p95_us = latencies[int(len(latencies) * 0.95)]
    p99_us = latencies[int(len(latencies) * 0.99)]
    max_us = latencies[-1]

    strict = os.environ.get("ZENITH_BENCH_STRICT", "").strip().lower() in ("1", "true", "yes")
    p50_budget_us = 250.0 if strict else 500.0
    p99_budget_us = 1000.0 if strict else 2000.0

    print(
        f"\n[BENCHMARK] Tier 1 Latency over {iterations} runs "
        f"({platform.platform()} | {platform.processor()} | Python {platform.python_version()}):"
    )
    print(f"  Mean: {mean_us:.2f} µs")
    print(f"  P50:  {p50_us:.2f} µs (budget < {p50_budget_us:.0f} µs)")
    print(f"  P95:  {p95_us:.2f} µs")
    print(f"  P99:  {p99_us:.2f} µs (budget < {p99_budget_us:.0f} µs)")
    print(f"  Max:  {max_us:.2f} µs")

    assert p50_us < p50_budget_us, f"P50 latency {p50_us:.2f}µs exceeds {p50_budget_us:.0f}µs budget"
    assert p99_us < p99_budget_us, f"P99 latency {p99_us:.2f}µs exceeds {p99_budget_us:.0f}µs budget"
