"""Core decision engine evaluating context, Tier 1, Tier 2, and Tier 3."""

import logging
import os
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Set

from zenith.core.audit import AuditLogger, keyed_fingerprint
from zenith.core.canary import CanaryRegistry
from zenith.core.context import SignedTaskContext, get_current_context
from zenith.core.evaluator import SafeASTEvaluator, is_finite_number, safe_interpolate
from zenith.core.exceptions import (
    ContextTamperedError,
    UnsafeExpressionError,
)
from zenith.core.metrics import DEFAULT_METRICS, MetricsRegistry
from zenith.core.rate_limit import VelocityCircuitBreaker
from zenith.core.shields import AutonomousThreatShield
from zenith.core.split_secret import SplitSecretDetector
from zenith.core.taint import TaintDetector, TaintState, get_session_taint_reason, is_session_tainted
from zenith.core.types import Decision, EvaluationResult, RiskLevel
from zenith.policies.schema import Tier1Rule, ToolPolicy, ZenithPolicy

_MODE_LOGGER = logging.getLogger("zenith.mode")
_MONITOR_WARNING_LOCK = threading.Lock()
_MONITOR_WARNING_EMITTED = False


def resolve_mode(explicit_mode: Optional[str] = None, policy_mode: Optional[str] = None) -> str:
    """Resolve enforcement mode with fail-closed precedence: explicit > ZENITH_MODE > policy > enforce."""
    candidate = explicit_mode
    source = "argument"
    if candidate is None:
        env_val = os.environ.get("ZENITH_MODE")
        if env_val is not None and env_val.strip():
            candidate = env_val
            source = "ZENITH_MODE"
    if candidate is None:
        candidate = policy_mode
        source = "policy.mode"
    if candidate is None:
        return "enforce"

    norm = str(candidate).strip().lower()
    if norm in ("enforce", "monitor"):
        return norm
    _MODE_LOGGER.warning(
        "Invalid Zenith mode %r from %s; failing closed to 'enforce'.",
        candidate,
        source,
    )
    return "enforce"


class PolicyEngine:
    """Evaluates proposed tool actions against loaded Zenith policies and TaskContext."""

    def __init__(self, policy: ZenithPolicy, mode: Optional[str] = None, metrics: Optional[MetricsRegistry] = None):
        global _MONITOR_WARNING_EMITTED
        self.policy = policy
        self.mode = resolve_mode(mode, policy.mode)
        self.metrics = metrics if metrics is not None else DEFAULT_METRICS
        rule_ids = [
            rule.id
            for tp in policy.tools.values()
            if tp.tier1 is not None
            for rule in tp.tier1.rules
        ]
        self.metrics.register_rule_ids(rule_ids)
        if self.mode == "monitor":
            with _MONITOR_WARNING_LOCK:
                if not _MONITOR_WARNING_EMITTED:
                    _MODE_LOGGER.warning("Zenith is in MONITOR mode: violations are logged, NOT blocked.")
                    _MONITOR_WARNING_EMITTED = True
        self.audit_logger = AuditLogger(
            log_path=policy.audit_log,
            enabled=bool(policy.audit_log != "disabled"),
            max_bytes=policy.audit_max_bytes,
            max_segments=policy.audit_max_segments,
        )
        self.threat_shield = AutonomousThreatShield(
            enabled=policy.builtin_shields,
            resolve_dns=policy.resolve_dns,
            airgapped=policy.airgapped,
            max_inspect_bytes=policy.max_inspect_bytes,
        )
        self.taint_detector = TaintDetector()
        self.split_secret_detector = SplitSecretDetector()
        self.canary_registry = CanaryRegistry()
        self._warned_canaries: Set[str] = set()
        self.circuit_breaker = VelocityCircuitBreaker()
        self._task_call_counts: Dict[str, int] = {}
        self._task_lock = threading.Lock()

    def evaluate(
        self,
        tool_name: str,
        args: Dict[str, Any],
        context: Optional[SignedTaskContext] = None,
        require_context: bool = False,
        taint_state: Optional[TaintState] = None,
        extra_metadata: Optional[Dict[str, Any]] = None,
    ) -> EvaluationResult:
        """Run full evaluation pipeline on proposed tool call.

        Args:
            tool_name: The name of the tool to be called.
            args: The dictionary of arguments passed to the tool.
            context: Optional explicit SignedTaskContext (otherwise read from contextvars).
            require_context: If True, reject calls that have no active TaskContext.
            taint_state: Optional thread-safe TaintState (used by multi-threaded proxies).
            extra_metadata: Optional metadata merged into the audit record.
        """
        t0 = time.perf_counter()
        result = self._evaluate_internal(
            tool_name=tool_name,
            args=args,
            context=context,
            require_context=require_context,
            taint_state=taint_state,
        )
        latency_us = (time.perf_counter() - t0) * 1_000_000

        # Finalize breaker reservation immediately for terminal decisions (ALLOW / BLOCK)
        if result._reservation_id is not None:
            if result.decision == Decision.BLOCK:
                if self.mode == "monitor":
                    self.circuit_breaker.finalize(result._reservation_id, approved=False)
                else:
                    self.circuit_breaker.finalize(result._reservation_id, approved=False)
                result._reservation_id = None
            elif result.decision == Decision.ALLOW:
                self.circuit_breaker.finalize(result._reservation_id, approved=True)
                result._reservation_id = None
            elif result.decision == Decision.REQUIRE_APPROVAL and self.mode == "monitor":
                self.circuit_breaker.finalize(result._reservation_id, approved=True)
                result._reservation_id = None

        would_block = False
        if self.mode == "monitor" and result.decision in (Decision.BLOCK, Decision.REQUIRE_APPROVAL):
            would_block = True
            result.would_have = result.decision
            result.decision = Decision.ALLOW
            result.enforced = False
            result.mode = "monitor"
        else:
            result.enforced = True
            result.would_have = None
            result.mode = self.mode

        effective_decision = result.would_have.value if result.would_have is not None else result.decision.value
        self.metrics.inc_decision(effective_decision, self.mode)
        self.metrics.inc_rule_hit(result.rule_id)

        is_canary = result.rule_id == "canary-token-triggered"
        if is_canary and self.mode == "monitor":
            fp_key = str((result.metadata or {}).get("canary_fingerprint", "canary"))
            with self._task_lock:
                if fp_key not in self._warned_canaries:
                    sys.stderr.write("CANARY TOKEN TRIGGERED (monitor mode): violation logged, NOT blocked.\n")
                    sys.stderr.flush()
                    self._warned_canaries.add(fp_key)

        if self.audit_logger.enabled:
            # Extract tool category and metric value if configured in policy
            tool_policy = self.policy.tools.get(tool_name)
            category = tool_policy.category if (tool_policy and tool_policy.category) else "general"
            metric_value = None
            if tool_policy and tool_policy.value_field and tool_policy.value_field in args:
                raw_val = args[tool_policy.value_field]
                if isinstance(raw_val, (int, float)) and not isinstance(raw_val, bool):
                    metric_value = float(raw_val)

            merged_meta = dict(result.metadata or {})
            if extra_metadata:
                merged_meta.update(extra_metadata)

            # Log audit entry
            active_ctx = context or get_current_context(require_context=False)
            if is_canary:
                audit_args: Any = self.canary_registry.redact_canaries(args)
            elif result.rule_id == "split-secret-dlp":
                audit_args = {"_redacted": "[REDACTED:SPLIT_SECRET]"}
            else:
                audit_args = args
            self.audit_logger.log(
                decision=result.decision,
                tool_name=tool_name,
                args=audit_args,
                reason=result.reason,
                risk_level=result.risk_level,
                latency_us=latency_us,
                rule_id=result.rule_id,
                task_id=active_ctx.task_id if active_ctx else None,
                agent_id=active_ctx.agent_id if active_ctx else None,
                user_id=active_ctx.user_id if active_ctx else None,
                metadata=merged_meta,
                category=category,
                metric_value=metric_value,
                policy_id=self.policy.policy_id,
                policy_sha256=self.policy.policy_sha256,
                mode=self.mode,
                would_block=would_block,
                would_have=result.would_have.value if result.would_have else None,
                canary=True if is_canary else None,
            )

        return result

    def finalize(self, result: EvaluationResult, approved: Optional[bool]) -> None:
        """Commit or release a pending circuit-breaker reservation after human approval resolves."""
        if result._reservation_id is not None:
            self.circuit_breaker.finalize(result._reservation_id, approved=approved)
            result._reservation_id = None

    def _evaluate_internal(
        self,
        tool_name: str,
        args: Dict[str, Any],
        context: Optional[SignedTaskContext] = None,
        require_context: bool = False,
        taint_state: Optional[TaintState] = None,
    ) -> EvaluationResult:
        trace: List[str] = []

        # 0. Session Taint Tracking Defense (consults both ContextVar and thread-safe TaintState)
        state_tainted = taint_state.is_tainted() if taint_state is not None else False
        if is_session_tainted() or state_tainted:
            taint_reason = (
                (taint_state.reason() if state_tainted and taint_state is not None else None)
                or get_session_taint_reason()
                or "Indirect prompt injection detected in prior tool output"
            )
            if self.policy.strict_taint_block:
                trace.append("taint: TAINTED -> BLOCK (strict_taint_block)")
                return EvaluationResult(
                    decision=Decision.BLOCK,
                    rule_id="taint-tracking-defense",
                    reason=f"Session Tainted: {taint_reason}. Action blocked by strict taint policy.",
                    risk_level=RiskLevel.CRITICAL,
                    trace=trace,
                )
            trace.append("taint: TAINTED -> REQUIRE_APPROVAL")
            return EvaluationResult(
                decision=Decision.REQUIRE_APPROVAL,
                rule_id="taint-tracking-defense",
                reason=f"Session Tainted: {taint_reason}. Action escalated to human approval.",
                prompt_message=f"Approve action '{tool_name}' for TAINTED session? ({taint_reason})",
                risk_level=RiskLevel.HIGH,
                trace=trace,
            )
        trace.append("taint: clean")

        # 1. Validate Context integrity & task-scoped authorization
        active_context = context or get_current_context(require_context=require_context)
        if active_context is not None:
            if not active_context.verify():
                raise ContextTamperedError(
                    f"Security Violation: Context signature mismatch for task '{active_context.task_id}'."
                )
            trace.append(f"context: verified (task={active_context.task_id})")

            if active_context.allowed_tools is not None and tool_name not in active_context.allowed_tools:
                trace.append(f"task-scope: BLOCK ('{tool_name}' not in allowed_tools)")
                return EvaluationResult(
                    decision=Decision.BLOCK,
                    rule_id="task-scope-violation",
                    reason=f"Tool '{tool_name}' is outside task's allowed_tools scope.",
                    risk_level=RiskLevel.HIGH,
                    trace=trace,
                )

            if active_context.max_calls is not None:
                with self._task_lock:
                    used = self._task_call_counts.get(active_context.task_id, 0)
                    if used >= active_context.max_calls:
                        trace.append(f"task-max-calls: BLOCK ({used} >= {active_context.max_calls})")
                        return EvaluationResult(
                            decision=Decision.BLOCK,
                            rule_id="task-max-calls-exceeded",
                            reason=f"Task '{active_context.task_id}' exceeded max_calls ({active_context.max_calls}).",
                            risk_level=RiskLevel.HIGH,
                            trace=trace,
                        )
                    self._task_call_counts[active_context.task_id] = used + 1
        else:
            trace.append("context: none")

        tool_policy_opt: Optional[ToolPolicy] = self.policy.tools.get(tool_name)

        # 1b. Canary Token Detection (runs even before custom rules)
        if self.canary_registry.has_canaries():
            canary_hit = self.canary_registry.inspect_arguments(args)
            if canary_hit is not None:
                canary_fp = keyed_fingerprint(canary_hit) or "canary"
                trace.append("canary: BLOCK (canary-token-triggered)")
                return EvaluationResult(
                    decision=Decision.BLOCK,
                    rule_id="canary-token-triggered",
                    reason="Registered canary decoy token detected in tool arguments.",
                    risk_level=RiskLevel.CRITICAL,
                    metadata={"canary": True, "canary_fingerprint": canary_fp},
                    trace=trace,
                )

        # 2. Autonomous Threat Shield Inspection (DLP, SSRF, Path Traversal, Injections)
        if self.policy.builtin_shields:
            threat = self.threat_shield.inspect_arguments(
                args,
                tool_shields=tool_policy_opt.shields if tool_policy_opt else None,
            )
            if threat:
                fp = keyed_fingerprint(threat.matched_value)
                meta: Dict[str, Any] = {
                    "threat_category": threat.category,
                    "field_path": threat.field_path,
                }
                if fp:
                    meta["matched_fingerprint"] = fp
                trace.append(f"shields: BLOCK ({threat.category} at {threat.field_path or 'args'})")
                return EvaluationResult(
                    decision=Decision.BLOCK,
                    rule_id="builtin-threat-shield",
                    reason=f"Autonomous Threat Shield violation ({threat.category}): {threat.description}",
                    risk_level=RiskLevel.CRITICAL,
                    metadata=meta,
                    trace=trace,
                )
            session_key = (
                (active_context.agent_id or active_context.task_id)
                if active_context is not None
                else "__default__"
            )
            split_match = self.split_secret_detector.inspect_and_record(session_key, args)
            if split_match is not None:
                trace.append(f"split-secret: BLOCK ({split_match.category})")
                return EvaluationResult(
                    decision=Decision.BLOCK,
                    rule_id="split-secret-dlp",
                    reason=f"Autonomous Threat Shield violation ({split_match.category}): {split_match.description}",
                    risk_level=RiskLevel.CRITICAL,
                    metadata={"threat_category": split_match.category},
                    trace=trace,
                )
            trace.append("shields: passed")

        # 3. Tool policy lookup
        if tool_name not in self.policy.tools:
            trace.append(f"policy: tool '{tool_name}' unlisted -> {self.policy.default_action.value}")
            return EvaluationResult(
                decision=self.policy.default_action,
                reason=(
                    f"Tool '{tool_name}' is not registered in policy '{self.policy.policy_id}'. "
                    "Default action applied."
                ),
                risk_level=RiskLevel.MEDIUM,
                trace=trace,
            )

        tool_policy: ToolPolicy = self.policy.tools[tool_name]
        trace.append(f"policy: tool '{tool_name}' matched (mode={tool_policy.mode})")

        # 3b. Validate value_field if configured (reject non-finite, negative, or boolean values)
        validated_metric: Optional[float] = None
        if tool_policy.value_field and tool_policy.value_field in args:
            raw_val = args[tool_policy.value_field]
            if not is_finite_number(raw_val) or float(raw_val) < 0:
                trace.append(f"value_field '{tool_policy.value_field}': BLOCK (invalid)")
                return EvaluationResult(
                    decision=Decision.BLOCK,
                    rule_id="invalid-value-field",
                    reason=(
                        f"Invalid value for '{tool_policy.value_field}': "
                        "must be a finite non-negative number."
                    ),
                    risk_level=RiskLevel.HIGH,
                    trace=trace,
                )
            validated_metric = float(raw_val)

        # 4. Velocity & Cumulative Spend Circuit Breaker check (reserve-then-commit)
        reservation_id: Optional[str] = None
        if tool_policy.rate_limit is not None:
            breaker_err, reservation_id = self.circuit_breaker.reserve(
                tool_name=tool_name,
                metric_value=validated_metric,
                config=tool_policy.rate_limit,
                agent_id=active_context.agent_id if active_context else None,
                user_id=active_context.user_id if active_context else None,
            )
            if breaker_err:
                trace.append("breaker: BLOCK (velocity-circuit-breaker)")
                return EvaluationResult(
                    decision=Decision.BLOCK,
                    rule_id="velocity-circuit-breaker",
                    reason=breaker_err,
                    risk_level=RiskLevel.HIGH,
                    trace=trace,
                )
            trace.append("breaker: reserved")

        res = self._evaluate_post_breaker(tool_name, tool_policy, args, active_context, trace)
        res._reservation_id = reservation_id
        return res

    def _evaluate_post_breaker(
        self,
        tool_name: str,
        tool_policy: ToolPolicy,
        args: Dict[str, Any],
        active_context: Optional[SignedTaskContext],
        trace: List[str],
    ) -> EvaluationResult:
        # Scope preparation for expression evaluation
        scope = {
            "args": args,
            "task": active_context.to_dict() if active_context else {},
            "tool_name": tool_name,
        }

        # 3. Tier 1 Deterministic Evaluation
        has_rules = bool(tool_policy.tier1 and tool_policy.tier1.rules)
        had_explicit_permission_rule = False

        if has_rules and tool_policy.tier1 is not None:
            for rule in tool_policy.tier1.rules:
                if rule.action == Decision.ALLOW and rule.on_violation is None:
                    had_explicit_permission_rule = True

                res = self._evaluate_tier1_rule(rule, scope, tool_name, trace)
                if res is not None:
                    res.trace = trace
                    return res

        # If the policy contained explicit permission rules and none matched, fail-closed to default_action
        if had_explicit_permission_rule:
            trace.append(f"tier1: no permission rule matched -> {self.policy.default_action.value}")
            return EvaluationResult(
                decision=self.policy.default_action,
                reason=(
                    f"Action '{tool_name}' did not match any authorized permission rules. "
                    f"Default action '{self.policy.default_action.value}' applied."
                ),
                risk_level=RiskLevel.MEDIUM,
                trace=trace,
            )

        # 4. Mode-based determination
        if tool_policy.mode == "approval_only":
            prompt = f"Approval required for tool '{tool_name}' execution."
            trace.append("mode: approval_only -> REQUIRE_APPROVAL")
            return EvaluationResult(
                decision=Decision.REQUIRE_APPROVAL,
                reason="Tool configured for mandatory human approval.",
                prompt_message=prompt,
                risk_level=RiskLevel.HIGH,
                trace=trace,
            )

        if tool_policy.mode in ("hybrid", "semantic_only") and tool_policy.tier2_semantic:
            if tool_policy.tier2_semantic.enabled:
                if self.policy.airgapped:
                    trace.append("tier2: BLOCK (airgapped)")
                    return EvaluationResult(
                        decision=Decision.BLOCK,
                        rule_id="airgapped-mode-defense",
                        reason="Air-gapped mode active: Outbound Tier 2 LLM network verification is forbidden.",
                        risk_level=RiskLevel.HIGH,
                        trace=trace,
                    )
                # Delegate to Tier 2 semantic analysis if enabled
                trace.append("tier2: invoking semantic verifier")
                sem_res = self._evaluate_tier2_semantic(tool_policy, args, active_context)
                sem_res.trace = trace
                return sem_res

        # Default fallback if all checks passed
        trace.append("fallback: ALLOW")
        return EvaluationResult(
            decision=Decision.ALLOW,
            reason="All deterministic policy checks passed.",
            risk_level=RiskLevel.LOW,
            trace=trace,
        )

    def _evaluate_tier1_rule(
        self,
        rule: Tier1Rule,
        scope: Dict[str, Any],
        tool_name: str,
        trace: Optional[List[str]] = None,
    ) -> Optional[EvaluationResult]:
        """Evaluate a single Tier 1 rule."""
        try:
            matched = bool(SafeASTEvaluator.evaluate(rule.condition, scope))
        except UnsafeExpressionError:
            raise
        except Exception as e:
            # Any expression error (e.g. missing dict key) fails closed
            if trace is not None:
                trace.append(f"rule '{rule.id}': ERROR -> BLOCK")
            return EvaluationResult(
                decision=Decision.BLOCK,
                rule_id=rule.id,
                reason=f"Rule '{rule.id}' condition evaluation failed: {e}",
                risk_level=RiskLevel.HIGH,
            )

        if matched:
            if trace is not None:
                trace.append(f"rule '{rule.id}': matched=True -> {rule.action.value}")
            if rule.action == Decision.BLOCK:
                msg = rule.message or f"Violated security rule '{rule.id}'."
                return EvaluationResult(
                    decision=Decision.BLOCK,
                    rule_id=rule.id,
                    reason=safe_interpolate(msg, scope),
                    risk_level=rule.risk_level,
                )

            if rule.action == Decision.REQUIRE_APPROVAL:
                prompt_tmpl = (
                    rule.approval.prompt
                    if rule.approval and rule.approval.prompt
                    else f"Approve tool '{tool_name}' execution?"
                )
                interpolated_prompt = safe_interpolate(prompt_tmpl, scope)
                fallback = rule.approval.fallback if rule.approval else Decision.BLOCK
                timeout_s = rule.approval.timeout_seconds if rule.approval else 60
                return EvaluationResult(
                    decision=Decision.REQUIRE_APPROVAL,
                    rule_id=rule.id,
                    reason=rule.message or f"Rule '{rule.id}' triggered human approval.",
                    prompt_message=interpolated_prompt,
                    risk_level=rule.risk_level,
                    metadata={"fallback": fallback.value, "timeout_seconds": timeout_s},
                )

            if rule.action == Decision.ALLOW:
                if rule.on_violation is not None:
                    # Assertion rule passed: continue checking subsequent rules
                    return None
                # Explicit allow rule matched
                return EvaluationResult(
                    decision=Decision.ALLOW,
                    rule_id=rule.id,
                    reason=rule.message or f"Allowed by rule '{rule.id}'.",
                    risk_level=rule.risk_level,
                )

        # Condition was NOT matched
        if rule.on_violation == Decision.BLOCK:
            if trace is not None:
                trace.append(f"rule '{rule.id}': matched=False -> BLOCK (on_violation)")
            msg = rule.message or f"Condition for rule '{rule.id}' not satisfied."
            return EvaluationResult(
                decision=Decision.BLOCK,
                rule_id=rule.id,
                reason=safe_interpolate(msg, scope),
                risk_level=rule.risk_level,
            )

        if rule.on_violation == Decision.REQUIRE_APPROVAL:
            prompt_tmpl = (
                rule.approval.prompt
                if rule.approval and rule.approval.prompt
                else f"Approve tool '{tool_name}' execution (condition violated)?"
            )
            interpolated_prompt = safe_interpolate(prompt_tmpl, scope)
            fallback = rule.approval.fallback if rule.approval else Decision.BLOCK
            return EvaluationResult(
                decision=Decision.REQUIRE_APPROVAL,
                rule_id=rule.id,
                reason=rule.message or f"Rule '{rule.id}' violation escalated to human approval.",
                prompt_message=interpolated_prompt,
                risk_level=rule.risk_level,
                metadata={"fallback": fallback.value},
            )

        return None

    def _evaluate_tier2_semantic(
        self, tool_policy: ToolPolicy, args: Dict[str, Any], context: Optional[SignedTaskContext]
    ) -> EvaluationResult:
        """Evaluate Tier 2 Semantic check (placeholder hook for Gemini verifier)."""
        # When semantic evaluation is active, import and execute isolated Gemini verifier
        from zenith.semantic.gemini import evaluate_semantic_intent
        semantic_cfg = tool_policy.tier2_semantic
        assert semantic_cfg is not None

        return evaluate_semantic_intent(
            args=args,
            context=context,
            config=semantic_cfg,
        )
