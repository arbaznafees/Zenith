"""Policy tracer for profiling agent tool calls and auto-generating security policies."""

from collections import defaultdict
from typing import Any, Dict, List, Optional, Set

import yaml

from zenith.core.shields import AutonomousThreatShield
from zenith.core.taint import TaintDetector
from zenith.core.types import Decision
from zenith.policies.schema import Tier1Config, Tier1Rule, ToolPolicy, ZenithPolicy


class PolicyTracer:
    """Observes agent tool invocations in Learn Mode and generates hardened baseline policies.

    Security properties enforced:
    - Never learns rules from blocked, tainted, or shield-flagged calls.
    - Synthesizes safe helper rules (`sql_is_single_select`, `email_domains_all_in`).
    - Emits explicit warning that generated policies require human review before production use.
    """

    def __init__(self, policy_id: str = "inferred-agent-policy"):
        self.policy_id = policy_id
        # tool_name -> list of invocation arg dictionaries
        self.observed_calls: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        self._active: bool = False
        self._shield = AutonomousThreatShield()
        self._taint_detector = TaintDetector()

    def record(
        self,
        tool_name: str,
        args: Dict[str, Any],
        *,
        decision: Optional[Decision] = None,
        tainted: bool = False,
    ) -> bool:
        """Record a clean observed tool execution. Ignores blocked, tainted, or malicious calls."""
        if tainted or decision == Decision.BLOCK:
            return False
        if self._shield.inspect_arguments(args) is not None:
            return False
        if self._taint_detector.scan_output(args) is not None:
            return False
        self.observed_calls[tool_name].append(dict(args))
        return True

    def __enter__(self) -> "PolicyTracer":
        self._active = True
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self._active = False

    def generate_policy(self) -> ZenithPolicy:
        """Analyze observed execution traces and synthesize a restrictive ZenithPolicy."""
        tool_policies: Dict[str, ToolPolicy] = {}

        for tool_name, calls in self.observed_calls.items():
            rules: List[Tier1Rule] = []

            # Aggregate parameter values
            param_values: Dict[str, List[Any]] = defaultdict(list)
            for call in calls:
                for k, v in call.items():
                    param_values[k].append(v)

            # Analyze SQL tool patterns
            if "query" in param_values or "sql" in tool_name.lower():
                rules.append(
                    Tier1Rule(
                        id=f"allow-readonly-select-{tool_name}",
                        condition="sql_is_single_select(args.query)",
                        action=Decision.ALLOW,
                        on_violation=Decision.BLOCK,
                        message=f"Only single read-only SELECT queries are permitted on '{tool_name}'.",
                    )
                )

            # Analyze parameters
            for param, values in param_values.items():
                non_null = [v for v in values if v is not None]
                if not non_null:
                    continue

                # 1. Numeric upper bound inference (e.g. amount, count, limit)
                if all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in non_null):
                    max_val = max(non_null)
                    # Add 25% safety margin, rounded to nice number
                    upper_bound = int(max_val * 1.25) if isinstance(max_val, int) else round(max_val * 1.25, 2)
                    if upper_bound == 0:
                        upper_bound = 10

                    rules.append(
                        Tier1Rule(
                            id=f"limit-{param}-ceiling",
                            condition=f"args.{param} <= {upper_bound}",
                            action=Decision.ALLOW,
                            on_violation=Decision.REQUIRE_APPROVAL,
                            message=f"Parameter '{param}' exceeds observed operational limit ({upper_bound}).",
                        )
                    )

                # 2. Email / Domain pattern inference
                elif any("email" in param.lower() or param in ("to", "recipient") for v in non_null):
                    domains: Set[str] = set()
                    for v in non_null:
                        if isinstance(v, str) and "@" in v:
                            domain = "@" + v.split("@")[-1].strip()
                            domains.add(domain)

                    if domains:
                        domain_list_str = str(sorted([d.lstrip("@") for d in domains]))
                        rules.append(
                            Tier1Rule(
                                id=f"whitelist-{param}-domains",
                                condition=f"email_domains_all_in(args.{param}, {domain_list_str})",
                                action=Decision.ALLOW,
                                on_violation=Decision.BLOCK,
                                message=f"Recipient in '{param}' must belong to observed authorized domains.",
                            )
                        )

                # 3. Categorical / Enum string inference (if distinct values <= 5 and >= 2 calls)
                elif all(isinstance(v, str) for v in non_null) and len(non_null) >= 2:
                    distinct = sorted(list(set(non_null)))
                    if 1 <= len(distinct) <= 5:
                        rules.append(
                            Tier1Rule(
                                id=f"allowlist-{param}-values",
                                condition=f"args.{param} in {distinct}",
                                action=Decision.ALLOW,
                                on_violation=Decision.BLOCK,
                                message=f"Parameter '{param}' must match observed allowed values {distinct}.",
                            )
                        )

            # Build tool policy
            tool_policies[tool_name] = ToolPolicy(
                description=f"Auto-generated policy for {tool_name} based on {len(calls)} observed executions.",
                mode="deterministic",
                tier1=Tier1Config(rules=rules) if rules else None,
            )

        return ZenithPolicy(
            version="1.0",
            policy_id=self.policy_id,
            default_action=Decision.BLOCK,
            tools=tool_policies,
        )

    def write_yaml(self, output_path: str) -> None:
        """Export inferred policy to formatted YAML file."""
        policy = self.generate_policy()
        data = policy.model_dump(mode="json", exclude_none=True)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(
                "# Zenith Security Policy auto-generated by Zenith Profiler\n"
                "# WARNING: Review all inferred rules carefully before deploying to production.\n"
            )
            yaml.dump(data, f, sort_keys=False, indent=2)
