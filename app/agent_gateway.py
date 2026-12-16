from app.main import evaluate_transaction


class AgentSecurityGateway:
    """
    Inspection gateway for transactions proposed by AI agents.

    This component evaluates transactions but never executes,
    signs, broadcasts, or approves them.
    """

    def __init__(self, transaction_tracker, blocked_recipients=None):
        self.transaction_tracker = transaction_tracker
        self.blocked_recipients = (
            blocked_recipients
            if blocked_recipients is not None
            else []
        )

    def inspect_transaction(self, transaction):
        if not isinstance(transaction, dict):
            raise ValueError("Transaction must be a dictionary")

        security_report = evaluate_transaction(
            transaction,
            transaction_tracker=self.transaction_tracker,
            blocked_recipients=self.blocked_recipients
        )

        register_inspection = getattr(
            self.transaction_tracker,
            "register_inspection",
            None
        )

        if not callable(register_inspection):
            raise ValueError("Inspection tracking is unavailable")

        transaction_id = transaction.get("transaction_id")

        security_report.setdefault("duplicate_inspection", False)

        if not register_inspection(transaction_id):
            security_report["risk_score"] = 100
            security_report["decision"] = "BLOCK"
            security_report["duplicate_inspection"] = True
            security_report["reasons"].append(
                "Duplicate inspection detected"
            )

        decision = security_report["decision"]

        if decision == "ALLOW":
            gateway_status = "PERMITTED"
            recommended_action = "SIMULATED_EXECUTION_ELIGIBLE"
            human_approval_required = False

        elif decision == "REQUIRE_CONFIRMATION":
            gateway_status = "APPROVAL_REQUIRED"
            recommended_action = "WAIT_FOR_HUMAN_APPROVAL"
            human_approval_required = True

        elif decision == "BLOCK":
            gateway_status = "REJECTED"
            recommended_action = "STOP_TRANSACTION"
            human_approval_required = False

        else:
            raise ValueError("Unknown security decision")

        return {
            "gateway": "AgentGuard AI Security Gateway",
            "inspection_only": True,
            "transaction_id": transaction.get("transaction_id"),
            "gateway_status": gateway_status,
            "recommended_action": recommended_action,
            "human_approval_required": human_approval_required,
            "security_report": security_report,
            "execution_performed": False,
            "transaction_signed": False,
            "transaction_broadcast": False
        }


_STATUS_FOR_DECISION = {
    "ALLOW": ("PERMITTED", "SIMULATED_EXECUTION_ELIGIBLE", False),
    "REQUIRE_CONFIRMATION": ("APPROVAL_REQUIRED", "WAIT_FOR_HUMAN_APPROVAL", True),
    "BLOCK": ("REJECTED", "STOP_TRANSACTION", False),
}

_STRICTNESS = {"ALLOW": 0, "REQUIRE_CONFIRMATION": 1, "BLOCK": 2}


def apply_agent_policy(result, transaction, policy, reserve_volume):
    """Enforce a per-agent (per-API-key) policy on a gateway result.

    The policy can only make a decision stricter, never looser. ``reserve_volume``
    is called with the amount only when the final decision is ALLOW, and must
    atomically return False when the agent's daily limit would be exceeded.
    """
    if not policy:
        return result

    report = result["security_report"]
    decision = report["decision"]
    reasons = []
    network = str(transaction.get("network", "")).strip().lower()
    amount = transaction.get("amount", 0)

    def tighten(new_decision, reason):
        nonlocal decision
        reasons.append(reason)
        if _STRICTNESS[new_decision] > _STRICTNESS[decision]:
            decision = new_decision

    allowed = policy.get("allowed_networks")
    if allowed and network not in allowed:
        tighten("BLOCK", f"Agent policy does not allow the {network or 'unknown'} network")

    max_amount = policy.get("max_transaction_amount")
    if max_amount is not None and amount > max_amount:
        tighten("BLOCK", "Agent policy per-transaction limit exceeded")

    if policy.get("always_require_approval"):
        tighten("REQUIRE_CONFIRMATION", "Agent policy requires human approval for every transaction")

    if decision == "ALLOW" and not reserve_volume(amount):
        tighten("BLOCK", "Agent policy daily limit reached")

    if reasons:
        report["reasons"].extend(reasons)
    if decision == "BLOCK" and reasons:
        report["risk_score"] = 100
    report["decision"] = decision
    status, action, needs_human = _STATUS_FOR_DECISION[decision]
    result["gateway_status"] = status
    result["recommended_action"] = action
    result["human_approval_required"] = needs_human
    result["agent_policy"] = {
        "applied": True,
        "max_transaction_amount": policy.get("max_transaction_amount"),
        "daily_limit": policy.get("daily_limit"),
        "allowed_networks": policy.get("allowed_networks"),
        "always_require_approval": bool(policy.get("always_require_approval")),
    }
    return result


# Ready-made per-agent policies (Phase 7). Amounts are in the network's main unit.
AGENT_POLICY_TEMPLATES = {
    "read_only_analyst": {
        "description": "Research or analysis agents: every transaction goes to a human.",
        "policy": {"max_transaction_amount": None, "daily_limit": None, "allowed_networks": None,
                   "always_require_approval": True},
    },
    "small_payments_bot": {
        "description": "Tipping or micro-payment bots: tiny amounts, tight daily budget.",
        "policy": {"max_transaction_amount": 0.5, "daily_limit": 2, "allowed_networks": None,
                   "always_require_approval": False},
    },
    "treasury_assistant": {
        "description": "Operations agents paying known suppliers: moderate caps, daily budget.",
        "policy": {"max_transaction_amount": 5, "daily_limit": 20, "allowed_networks": None,
                   "always_require_approval": False},
    },
    "near_only_trader": {
        "description": "Trading agents confined to NEAR with a per-trade cap.",
        "policy": {"max_transaction_amount": 2, "daily_limit": 10, "allowed_networks": ["near"],
                   "always_require_approval": False},
    },
}
