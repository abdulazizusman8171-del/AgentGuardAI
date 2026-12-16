import os
from app.wallet_behavior_analyzer import analyze_wallet_behavior
import logging
import hmac
import time
from datetime import datetime, timezone
from threading import Lock
from typing import Any

from fastapi import FastAPI, HTTPException, Request, Query, Response
from fastapi.staticfiles import StaticFiles
from starlette.responses import JSONResponse
from fastapi.templating import Jinja2Templates
from pathlib import Path

logger = logging.getLogger(__name__)

from app.main import evaluate_transaction, validate_recipient_address
from app.security_intelligence import generate_security_insights
from app.storage import SQLiteTransactionTracker
from app.workflow import TransactionWorkflow
from app.agent_gateway import AGENT_POLICY_TEMPLATES, AgentSecurityGateway, apply_agent_policy
from app.approval import ApprovalManager
from app.authorization import WalletAuthorization, AuthorizationError
from app.near_client import NearRPCClient, NearRPCError
from app.near_transaction_analyzer import analyze_near_transaction
from app.access_key_analyzer import analyze_access_key
from app.near_market import NearMarketClient, NearMarketError
from app.auth import hash_password, verify_password, generate_session_token, hash_token, generate_approval_key, verify_approval_key
from app.auth_models import RegistrationRequest, EmailVerificationRequest, LoginRequest, ApprovalKeyRecoveryRequest, OrganizationCreateRequest, OrganizationInvitationRequest, OrganizationInvitationAcceptRequest
from app.email_service import send_verification_email, send_approval_key_recovery_email, send_password_reset_email
from app.bnb_v7 import router as bnb_v7_router

from app.final_security import (
    enforce_login_rate_limit,
    record_login_failure,
    new_csrf_token,
    require_csrf,
    enforce_gateway_rate_limit,
)



# Shared NEAR market-data cache to reduce CoinGecko requests.
NEAR_MARKET_CACHE_TTL = 60
NEAR_MARKET_STALE_TTL = 900

_near_market_cache = {
    "data": None,
    "fetched_at": None
}
_near_market_cache_lock = Lock()

# Shared NEAR large-buy cache to reduce GeckoTerminal requests.
NEAR_LARGE_BUYS_CACHE_TTL = 60
NEAR_LARGE_BUYS_STALE_TTL = 900

_near_large_buys_cache = {
    "data": None,
    "fetched_at": None
}
_near_large_buys_cache_lock = Lock()




class GatewayRequestSizeLimitMiddleware:
    """Reject oversized request bodies sent to the inspection gateway."""

    MAX_BODY_BYTES = 64 * 1024

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if (
            scope["type"] != "http"
            or scope.get("path") != "/agent/inspect"
        ):
            await self.app(scope, receive, send)
            return

        headers = dict(scope.get("headers", []))
        content_length = headers.get(b"content-length")

        if content_length:
            try:
                if int(content_length) > self.MAX_BODY_BYTES:
                    response = JSONResponse(
                        status_code=413,
                        content={"detail": "Gateway request body is too large."}
                    )
                    await response(scope, receive, send)
                    return
            except ValueError:
                response = JSONResponse(
                    status_code=400,
                    content={"detail": "Invalid Content-Length header."}
                )
                await response(scope, receive, send)
                return

        received_bytes = 0

        async def limited_receive():
            nonlocal received_bytes

            message = await receive()

            if message["type"] == "http.request":
                received_bytes += len(message.get("body", b""))

                if received_bytes > self.MAX_BODY_BYTES:
                    raise RequestBodyTooLarge()

            return message

        try:
            await self.app(scope, limited_receive, send)
        except RequestBodyTooLarge:
            response = JSONResponse(
                status_code=413,
                content={"detail": "Gateway request body is too large."}
            )
            await response(scope, receive, send)


class RequestBodyTooLarge(Exception):
    pass


app = FastAPI(
    title="AgentGuard AI",
    description="Blockchain transaction security API",
    version="0.3.0"
)

app.include_router(bnb_v7_router)

app.add_middleware(GatewayRequestSizeLimitMiddleware)

from app.ops.request_logging import RequestContextMiddleware  # noqa: E402

app.add_middleware(RequestContextMiddleware)

tracker = SQLiteTransactionTracker()

approval_manager = ApprovalManager(
    storage=tracker,
    approval_lifetime=300
)

wallet_authorization = WalletAuthorization(storage=tracker, lifetime=300)

BLOCKED_RECIPIENTS = [
    address.strip()
    for address in os.getenv(
        "AGENTGUARD_BLOCKED_RECIPIENTS", ""
    ).split(",")
    if address.strip()
]

workflow = TransactionWorkflow(
    transaction_tracker=tracker,
    blocked_recipients=BLOCKED_RECIPIENTS
)
BASE_DIR = Path(__file__).resolve().parent

app.mount(
    "/static",
    StaticFiles(directory=BASE_DIR / "static"),
    name="static"
)

templates = Jinja2Templates(
    directory=BASE_DIR / "templates"
)




@app.post("/auth/register")
def register_user(payload: RegistrationRequest):
    email = payload.email.strip().lower()

    if len(email) > 254 or not __import__("re").fullmatch(
        r"[^\s@]+@[^\s@]+\.[^\s@]+", email
    ):
        raise HTTPException(
            status_code=422,
            detail="A valid email address is required."
        )

    password_hash, password_salt = hash_password(payload.password)
    current_time = int(time.time())

    try:
        user_id = tracker.create_user(
            email,
            password_hash,
            password_salt,
            current_time
        )

        verification_token = generate_session_token()

        tracker.create_account_token(
            user_id,
            hash_token(verification_token),
            "EMAIL_VERIFICATION",
            current_time,
            current_time + 1800
        )

        dev_mode = os.getenv("AGENTGUARD_DEV_MODE", "false").lower() == "true"
        public_url = os.getenv("AGENTGUARD_PUBLIC_URL", "").lower()
        local_url = public_url.startswith(("http://127.0.0.1", "http://localhost"))

        if dev_mode and local_url and not os.getenv("RENDER"):
            print(
                "\n[AGENTGUARD LOCAL DEVELOPMENT] "
                "Email verification token:\n"
                f"{verification_token}\n",
                flush=True
            )
        else:
            send_verification_email(email, verification_token)

        return {
            "success": True,
            "message": (
                "Account created. Check your email "
                "to verify your account."
            )
        }

    except ValueError as error:
        raise HTTPException(
            status_code=409,
            detail=str(error)
        )

    except Exception:
        if "user_id" in locals():
            tracker.delete_unverified_user(user_id)

        raise HTTPException(
            status_code=503,
            detail="Registration email could not be delivered. Please try again."
        )


@app.post("/auth/verify-email")
def verify_email(payload: EmailVerificationRequest):
    current_time = int(time.time())

    try:
        verified = tracker.verify_email_with_token(
            hash_token(payload.token),
            current_time
        )

        if not verified:
            raise HTTPException(
                status_code=400,
                detail="Verification token is invalid, expired, or already used."
            )

        return {
            "success": True,
            "message": "Email verified successfully. You can now log in."
        }

    except ValueError:
        raise HTTPException(
            status_code=400,
            detail="Email verification failed."
        )

@app.get("/", include_in_schema=False)
def dashboard(request: Request):
    csrf_token = request.cookies.get("agentguard_csrf")

    if not csrf_token:
        csrf_token = new_csrf_token()

    secure_setting = os.getenv("AGENTGUARD_COOKIE_SECURE")
    secure_cookie = (
        secure_setting.lower() == "true"
        if secure_setting is not None
        else request.url.scheme == "https"
    )

    page = templates.TemplateResponse(
        request=request,
        name="index.html",
        context={}
    )

    page.set_cookie(
        key="agentguard_csrf",
        value=csrf_token,
        max_age=SESSION_DURATION_SECONDS,
        httponly=False,
        secure=secure_cookie,
        samesite="lax",
        path="/"
    )

    return page

@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "AgentGuard AI",
        "version": "0.3.0"
    }


_background_jobs = None


@app.on_event("startup")
def start_background_jobs():
    global _background_jobs
    from app.ops.scheduler import BackgroundJobs, jobs_from_environment
    jobs = jobs_from_environment(lambda: tracker, lambda: chain_adapter_factory)
    if jobs:
        _background_jobs = BackgroundJobs(jobs).start()
        logger.info("Started background jobs: %s", ", ".join(name for name, _, _ in jobs))


@app.on_event("shutdown")
def stop_background_jobs():
    if _background_jobs is not None:
        _background_jobs.stop()


@app.get("/health/ready")
def readiness_check():
    """Readiness for load balancers: the database answers a query."""
    try:
        tracker.get_sentinel_heartbeat()
    except Exception:
        raise HTTPException(status_code=503, detail="Database unavailable")
    return {"status": "ready"}
@app.get("/near/accounts/{account_id}")
def get_near_account(
    account_id: str,
    network: str = "mainnet"
):
    try:
        client = NearRPCClient(network=network)

        account_data = client.get_account(account_id)

        return {
            "success": True,
            "data": account_data
        }

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

    except NearRPCError as error:
        raise HTTPException(
            status_code=502,
            detail=str(error)
        )


@app.get("/near/accounts/{account_id}/access-keys")
def get_near_access_keys(
    account_id: str,
    network: str = "mainnet"
):
    try:
        client = NearRPCClient(network=network)
        access_key_data = client.get_access_keys(account_id)

        risk_counts = {
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0
        }

        for key in access_key_data["keys"]:
            assessment = analyze_access_key(key)
            key["risk_assessment"] = assessment
            risk_counts[assessment["risk_level"]] += 1

        access_key_data["risk_summary"] = {
            "assessed_keys": len(access_key_data["keys"]),
            "high_risk": risk_counts["HIGH"],
            "medium_risk": risk_counts["MEDIUM"],
            "low_risk": risk_counts["LOW"],
            "assessment_type": "heuristic"
        }

        return {
            "success": True,
            "data": access_key_data
        }

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

    except NearRPCError as error:
        raise HTTPException(
            status_code=502,
            detail=str(error)
        )

@app.get("/near/network-activity")
def get_near_network_activity(network: str = "mainnet"):
    try:
        client = NearRPCClient(network=network)
        activity = client.get_network_activity()

        return {
            "success": True,
            "data": activity
        }

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

    except NearRPCError as error:
        raise HTTPException(
            status_code=502,
            detail=str(error)
        )

def get_cached_near_market_data():
    with _near_market_cache_lock:
        now = time.monotonic()
        cached_data = _near_market_cache["data"]
        fetched_at = _near_market_cache["fetched_at"]

        # Return fresh data without contacting CoinGecko.
        if (
            cached_data is not None
            and fetched_at is not None
            and now - fetched_at < NEAR_MARKET_CACHE_TTL
        ):
            return cached_data

        try:
            market_data = NearMarketClient().get_market_data()

            _near_market_cache["data"] = market_data
            _near_market_cache["fetched_at"] = time.monotonic()

            return market_data

        except NearMarketError:
            # Use the last successful result during temporary provider failures.
            if (
                cached_data is not None
                and fetched_at is not None
                and time.monotonic() - fetched_at < NEAR_MARKET_STALE_TTL
            ):
                return cached_data

            raise


def get_cached_near_large_buys():
    with _near_large_buys_cache_lock:
        now = time.monotonic()
        cached_data = _near_large_buys_cache["data"]
        fetched_at = _near_large_buys_cache["fetched_at"]
        last_updated = _near_large_buys_cache.get("last_updated")

        if (
            cached_data is not None
            and fetched_at is not None
            and now - fetched_at < NEAR_LARGE_BUYS_CACHE_TTL
        ):
            return {
                "data": cached_data,
                "last_updated": last_updated,
                "is_stale": False
            }

        try:
            buys = NearMarketClient().get_large_buys()
            updated_at = datetime.now(timezone.utc).isoformat()

            _near_large_buys_cache["data"] = buys
            _near_large_buys_cache["fetched_at"] = time.monotonic()
            _near_large_buys_cache["last_updated"] = updated_at

            return {
                "data": buys,
                "last_updated": updated_at,
                "is_stale": False
            }

        except NearMarketError:
            if (
                cached_data is not None
                and fetched_at is not None
                and time.monotonic() - fetched_at < NEAR_LARGE_BUYS_STALE_TTL
            ):
                return {
                    "data": cached_data,
                    "last_updated": last_updated,
                    "is_stale": True
                }

            raise

@app.get("/near/market")
def get_near_market():
    try:
        market_data = get_cached_near_market_data()

        return {
            "success": True,
            "data": market_data
        }

    except NearMarketError as error:
        raise HTTPException(
            status_code=502,
            detail=str(error)
        )

@app.get("/near/transactions/{tx_hash}")
def get_near_transaction(
    tx_hash: str,
    sender_account_id: str,
    network: str = "mainnet"
):
    try:
        client = NearRPCClient(network=network)

        transaction_data = client.get_transaction(
            tx_hash,
            sender_account_id
        )

        return {
            "success": True,
            "data": transaction_data
        }

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

    except NearRPCError as error:
        raise HTTPException(
            status_code=502,
            detail=str(error)
        )

@app.get("/near/transactions/{tx_hash}/analysis")
def analyze_near_transaction_route(
    tx_hash: str,
    sender_account_id: str,
    network: str = "mainnet"
):
    """Retrieve and analyze finalized NEAR transaction and receipt data."""

    try:
        client = NearRPCClient(network=network)

        transaction_data = client.get_transaction(
            tx_hash,
            sender_account_id
        )

        analysis = analyze_near_transaction(transaction_data)

        return {
            "success": True,
            "data": analysis
        }

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

    except NearRPCError as error:
        raise HTTPException(
            status_code=502,
            detail=str(error)
        )


@app.post("/evaluate")
def evaluate(payload: dict[str, Any]):

    try:
        return evaluate_transaction(
            with_server_trust(payload, None),
            transaction_tracker=tracker,
            blocked_recipients=BLOCKED_RECIPIENTS
        )

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

@app.post("/agent/inspect")
def inspect_agent_transaction(
    payload: dict[str, Any],
    request: Request
):
    """
    Inspect an AI-agent-proposed transaction without executing it.
    Requires a valid developer API key.
    """

    raw_key = request.headers.get("X-API-Key", "")

    if not isinstance(raw_key, str) or not raw_key.startswith("ag_live_"):
        raise HTTPException(
            status_code=401,
            detail="A valid AgentGuard API key is required."
        )

    try:
        supplied_hash = hash_token(raw_key)
        key_record = tracker.get_developer_api_key(supplied_hash)
    except (ValueError, TypeError):
        key_record = None

    if (
        not key_record
        or not hmac.compare_digest(key_record["key_hash"], supplied_hash)
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid or revoked AgentGuard API key."
        )

    def record_event_safely(**event):
        try:
            tracker.record_developer_api_event(**event)
        except Exception:
            # Analytics must never interrupt security inspection.
            logger.exception("Unable to record developer analytics event")

    try:
        enforce_gateway_rate_limit(request, key_record["id"])
    except HTTPException as error:
        if error.status_code == 429:
            record_event_safely(
                user_id=key_record["user_id"],
                api_key_id=key_record["id"],
                event_type="RATE_LIMIT",
                http_status=429,
                created_at=int(time.time())
            )
        raise

    if not tracker.update_developer_api_key_usage(
        key_record["id"], int(time.time())
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid or revoked AgentGuard API key."
        )

    try:
        gateway = AgentSecurityGateway(
            transaction_tracker=tracker,
            blocked_recipients=BLOCKED_RECIPIENTS
        )

        trusted_payload = with_server_trust(payload, key_record["user_id"])
        result = gateway.inspect_transaction(trusted_payload)

        policy = tracker.get_agent_policy(key_record["id"])
        today = int(time.time()) // 86400
        result = apply_agent_policy(
            result,
            trusted_payload,
            policy,
            lambda amount: tracker.reserve_agent_permitted_volume(
                key_record["id"], today, amount, (policy or {}).get("daily_limit")
            )
        )
        security_report = result.get("security_report") or {}

        risk_score = security_report.get("risk_score")
        if type(risk_score) is not int or not 0 <= risk_score <= 100:
            risk_score = None

        record_event_safely(
            user_id=key_record["user_id"],
            api_key_id=key_record["id"],
            event_type="INSPECTION",
            gateway_status=result["gateway_status"],
            risk_score=risk_score,
            duplicate_inspection=(
                security_report.get("duplicate_inspection") is True
            ),
            http_status=200,
            created_at=int(time.time())
        )

        try:
            tracker.record_agent_activity(
                key_record["id"], key_record["user_id"], trusted_payload, result, int(time.time())
            )
        except Exception:  # the activity log must never break an inspection
            logger.exception("Unable to record agent activity")

        return result

    except ValueError as error:
        record_event_safely(
            user_id=key_record["user_id"],
            api_key_id=key_record["id"],
            event_type="INSPECTION",
            http_status=400,
            created_at=int(time.time())
        )

        raise HTTPException(
            status_code=400,
            detail=str(error)
        )


@app.post("/intelligence")
def security_intelligence(payload: dict[str, Any], request: Request):
    # Public inspections remain available. When a valid session is present,
    # attribute the assessment to that account; anonymous records stay ownerless.
    owner_user_id = get_optional_authenticated_user(request)
    owner_user_id = owner_user_id["id"] if owner_user_id else None
    payload = with_server_trust(payload, owner_user_id)

    try:
        security_report = evaluate_transaction(
            payload,
            transaction_tracker=tracker,
            blocked_recipients=BLOCKED_RECIPIENTS
        )

        # evaluate_transaction already performs the wallet-bound BNB V7
        # preflight. Reuse that result instead of making a second RPC call
        # without the sender wallet (which would fail closed incorrectly).
        bnb_preflight = security_report.get("bnb_v7")
        if bnb_preflight is not None:
            security_report["bnb_v7_preflight"] = bnb_preflight

        tracker.record_transaction_assessment(
            payload,
            security_report,
            execution_status="NOT_EXECUTED",
            owner_user_id=owner_user_id
        )

        intelligence = generate_security_insights(
            security_report
        )

        return {
            "success": True,
            "security_report": security_report,
            "intelligence": intelligence,
            "bnb_v7_preflight": bnb_preflight
        }

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )


def _resolve_transaction_explorer(network, chain_id, transaction_hash):
    """Return an explorer URL only for recognised networks and valid hashes."""
    import re

    if not isinstance(transaction_hash, str):
        return None

    tx_hash = transaction_hash.strip()

    if re.fullmatch(r"0x[a-fA-F0-9]{64}", tx_hash):
        explorers = {
            1: "https://etherscan.io/tx/",
            11155111: "https://sepolia.etherscan.io/tx/",
            56: "https://bscscan.com/tx/",
            97: "https://testnet.bscscan.com/tx/",
            137: "https://polygonscan.com/tx/",
            80002: "https://amoy.polygonscan.com/tx/",
            42161: "https://arbiscan.io/tx/",
            421614: "https://sepolia.arbiscan.io/tx/",
            10: "https://optimistic.etherscan.io/tx/",
            11155420: "https://sepolia-optimism.etherscan.io/tx/",
            8453: "https://basescan.org/tx/",
            84532: "https://sepolia.basescan.org/tx/",
            43114: "https://snowtrace.io/tx/",
            43113: "https://testnet.snowtrace.io/tx/",
        }
        base = explorers.get(chain_id)
        return base + tx_hash if base else None

    if re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]{32,64}", tx_hash):
        normalized = str(network or "").strip().lower()
        if normalized in ("near", "near-mainnet", "near mainnet"):
            return "https://nearblocks.io/txns/" + tx_hash
        if normalized in ("near-testnet", "near testnet"):
            return "https://testnet.nearblocks.io/txns/" + tx_hash

    return None


@app.get("/transactions/history")
def transaction_history(
    request: Request,
    limit: int = Query(default=50, ge=1, le=200)
):
    # History is private and must never expose ownerless/public assessments.
    user = get_authenticated_user(request)
    try:
        transactions = tracker.get_assessment_history(
            owner_user_id=user["id"],
            limit=limit
        )

        for item in transactions:
            item["explorer_url"] = _resolve_transaction_explorer(
                item.get("network"),
                item.get("chain_id"),
                item.get("transaction_hash")
            )

        return {
            "success": True,
            "transactions": transactions
        }

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )


@app.get("/approvals")
def list_approvals(request: Request, status: str | None = None, limit: int = Query(default=50, ge=1, le=200)):
    user = get_authenticated_user(request)
    require_personal_approval_key(request, user)
    try:
        approvals = tracker.get_approvals(status=status, limit=limit, owner_user_id=user["id"])
        return {"success": True, "approvals": approvals}
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))


@app.post("/approvals")
def create_approval(payload: dict[str, Any], request: Request):
    trust_user = get_optional_authenticated_user(request)
    payload = with_server_trust(payload, trust_user["id"] if trust_user else None)
    security_report = evaluate_transaction(payload, transaction_tracker=tracker, blocked_recipients=BLOCKED_RECIPIENTS)
    if security_report["decision"] != "REQUIRE_CONFIRMATION":
        optional_user = get_optional_authenticated_user(request)
        tracker.record_transaction_assessment(
            payload, security_report, execution_status="NOT_EXECUTED",
            owner_user_id=optional_user["id"] if optional_user else None
        )
        return {"approval_required": False, "security_report": security_report, "message": "This transaction does not require approval."}
    user = get_authenticated_user(request)
    require_csrf(request)
    approval = approval_manager.create_approval(payload, owner_user_id=user["id"])
    tracker.record_transaction_assessment(
        payload, security_report, execution_status="AWAITING_CONFIRMATION",
        owner_user_id=user["id"]
    )
    return {"approval_required": True, "security_report": security_report, "approval": approval}


@app.post("/approvals/{approval_id}/approve")
def approve_transaction(approval_id: str, payload: dict[str, Any], request: Request):
    user = get_authenticated_user(request)
    require_csrf(request)
    require_personal_approval_key(request, user)
    payload = with_server_trust(payload, user["id"])
    try:
        return approval_manager.approve_transaction(approval_id, payload, owner_user_id=user["id"])
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))


@app.post("/authorization/nonce")
def create_wallet_authorization_nonce(payload: dict[str, Any], request: Request):
    """Issue a short-lived EIP-712 intent for the authenticated wallet to sign."""
    user = get_authenticated_user(request)
    require_csrf(request)
    try:
        transaction = payload.get("transaction")
        wallet_address = payload.get("wallet_address")
        chain_id = payload.get("chain_id", 97)
        if type(chain_id) is not int:
            raise AuthorizationError("chain_id must be an integer")
        return wallet_authorization.issue(
            transaction=transaction, wallet_address=wallet_address,
            user_id=user["id"], session_id=user["_session_id"], chain_id=chain_id
        )
    except AuthorizationError as error:
        raise HTTPException(status_code=400, detail=str(error))


@app.post("/process")
def process_transaction(payload: dict[str, Any], request: Request):

    try:
        transaction = payload.copy()

        if "confirmed" in transaction:
            raise ValueError(
                "Client-supplied confirmation is not accepted. "
                "Use an approval ID instead."
            )

        approval_id = transaction.pop("approval_id", None)
        wallet_auth = transaction.pop("wallet_authorization", None)
        simulated_success = transaction.pop("simulated_success", True)

        if type(simulated_success) is not bool:
            raise ValueError("Execution result must be True or False")

        is_bnb_transaction = str(transaction.get("network", "")).strip().lower() == "bnb"
        user = get_optional_authenticated_user(request)
        verified_wallet_authorization = None
        verified_chain_id = None

        # Verify the wallet signature without consuming its one-time nonce.
        if is_bnb_transaction:
            user = get_authenticated_user(request)
            require_csrf(request)
            if not isinstance(wallet_auth, dict):
                raise HTTPException(
                    status_code=401,
                    detail="Cryptographic wallet authorization is required for BNB transactions."
                )
            try:
                verified_wallet_authorization = wallet_authorization.verify_signature(
                    transaction=transaction,
                    wallet_address=transaction.get("wallet_address"),
                    user_id=user["id"],
                    nonce=wallet_auth.get("nonce"),
                    expires_at=wallet_auth.get("expires_at"),
                    signature=wallet_auth.get("signature"),
                    chain_id=wallet_auth.get("chain_id", 97),
                )
                verified_chain_id = verified_wallet_authorization["chain_id"]
            except AuthorizationError as error:
                raise HTTPException(status_code=401, detail=str(error))

        transaction = with_server_trust(transaction, user["id"] if user else None)

        security_report = evaluate_transaction(
            transaction,
            transaction_tracker=tracker,
            blocked_recipients=BLOCKED_RECIPIENTS
        )

        confirmed = False
        requires_approval = security_report["decision"] == "REQUIRE_CONFIRMATION"

        if requires_approval:
            if user is None:
                user = get_authenticated_user(request)
            require_csrf(request)
            require_personal_approval_key(request, user)
            if not approval_id:
                tracker.record_transaction_assessment(
                    transaction, security_report,
                    execution_status="APPROVAL_REQUIRED",
                    owner_user_id=user["id"] if user else None,
            chain_id=verified_chain_id
                )
                raise HTTPException(
                    status_code=403,
                    detail="An approval ID is required for confirmation-required transactions."
                )

        elif approval_id is not None:
            raise ValueError(
                "An approval ID was supplied for a transaction "
                "that does not require confirmation."
            )

        # For BNB, consume the wallet nonce and any required approval in one
        # SQLite transaction. A missing/invalid approval leaves the nonce unused.
        if is_bnb_transaction:
            atomic_args = {
                "nonce_hash": verified_wallet_authorization["nonce_hash"],
                "user_id": user["id"],
                "session_id": user["_session_id"],
                "wallet_address": verified_wallet_authorization["wallet_address"],
                "chain_id": verified_wallet_authorization["chain_id"],
                "intent_hash": verified_wallet_authorization["intent_hash"],
                "expires_at": verified_wallet_authorization["expires_at"],
                "now": int(time.time()),
            }
            if requires_approval:
                approval_json, approval_fingerprint = (
                    approval_manager.fingerprint_transaction(transaction)
                )
                atomic_result = tracker.consume_wallet_authorization_and_approval(
                    **atomic_args,
                    approval_id=approval_id,
                    approval_transaction_json=approval_json,
                    approval_fingerprint=approval_fingerprint,
                )
            else:
                atomic_result = tracker.consume_wallet_authorization_and_approval(
                    **atomic_args
                )

            if not atomic_result["consumed"]:
                reason = atomic_result["reason"]
                if reason.startswith("Authorization nonce"):
                    raise HTTPException(status_code=401, detail=reason)
                tracker.record_transaction_assessment(
                    transaction, security_report,
                    execution_status="APPROVAL_REJECTED",
                    owner_user_id=user["id"] if user else None,
            chain_id=verified_chain_id
                )
                return {
                    "security_report": security_report,
                    "execution_result": {
                        "status": "APPROVAL_REJECTED",
                        "message": reason,
                    },
                }

            confirmed = requires_approval

        elif requires_approval:
            # Preserve the existing approval workflow for non-BNB networks.
            approval_result = approval_manager.consume_approval(
                approval_id, transaction, owner_user_id=user["id"]
            )
            if not approval_result["consumed"]:
                tracker.record_transaction_assessment(
                    transaction, security_report,
                    execution_status="APPROVAL_REJECTED",
                    owner_user_id=user["id"] if user else None,
            chain_id=verified_chain_id
                )
                return {
                    "security_report": security_report,
                    "execution_result": {
                        "status": "APPROVAL_REJECTED",
                        "message": approval_result["message"],
                    },
                }
            confirmed = True

        execution_result = workflow.executor.execute(
            transaction=transaction,
            security_report=security_report,
            confirmed=confirmed,
            simulated_success=simulated_success
        )

        tracker.record_transaction_assessment(
            transaction,
            security_report,
            execution_status=execution_result["status"],
            owner_user_id=user["id"] if user else None,
            chain_id=verified_chain_id
        )

        return {
            "security_report": security_report,
            "execution_result": execution_result
        }

    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))


@app.get("/near/large-buys")
def get_near_large_buys():
    try:
        result = get_cached_near_large_buys()

        return {
            "success": True,
            "data": result["data"],
            "last_updated": result["last_updated"],
            "is_stale": result["is_stale"],
            "source": "GeckoTerminal",
            "scope": "Ref Finance USDC/wNEAR pool"
        }

    except NearMarketError as error:
        raise HTTPException(
            status_code=502,
            detail=str(error)
        )



def require_personal_approval_key(request: Request, user: dict):
    supplied = request.headers.get("X-Approval-Key", "")
    if not verify_approval_key(supplied, user.get("approval_key_hash")):
        raise HTTPException(status_code=401, detail="A valid personal Approval Key is required.")


# ==========================================
# USER LOGIN AND SESSION AUTHENTICATION
# ==========================================

SESSION_DURATION_SECONDS = 12 * 60 * 60
SESSION_COOKIE_NAME = "agentguard_session"


def get_authenticated_user(request: Request):
    session_token = request.cookies.get(SESSION_COOKIE_NAME)

    if not session_token:
        raise HTTPException(status_code=401, detail="Authentication required.")

    try:
        session = tracker.get_valid_user_session(
            hash_token(session_token),
            int(time.time())
        )
    except (ValueError, TypeError):
        session = None

    if not session:
        raise HTTPException(status_code=401, detail="Session expired or invalid.")

    user = tracker.get_user_by_id(session["user_id"])

    if not user or not user["email_verified"]:
        raise HTTPException(status_code=401, detail="Authentication required.")

    # Keep the active session identity attached to the authenticated principal.
    user["_session_id"] = session["id"]
    return user


def get_optional_authenticated_user(request: Request):
    """Return the verified session user, or None for anonymous/expired sessions."""
    try:
        return get_authenticated_user(request)
    except HTTPException as error:
        if error.status_code == 401:
            return None
        raise


# ==========================================
# PRIVATE PLATFORM ADMIN CONTROL CENTER
# ==========================================

def get_platform_admin_user(request: Request):
    """Require an authenticated, verified user explicitly allowlisted as admin."""
    user = get_authenticated_user(request)
    allowed_emails = {
        item.strip().lower()
        for item in os.getenv("AGENTGUARD_ADMIN_EMAILS", "").split(",")
        if item.strip()
    }

    # Fail closed: with no allowlist configured, nobody receives admin access.
    if not allowed_emails or user.get("email", "").strip().lower() not in allowed_emails:
        raise HTTPException(status_code=403, detail="Platform administrator access required.")
    return user


@app.get("/admin/control-center", include_in_schema=False)
def admin_control_center(request: Request):
    get_platform_admin_user(request)
    response = templates.TemplateResponse(
        request=request,
        name="admin_control_center.html",
        context={}
    )
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
    response.headers["Pragma"] = "no-cache"
    return response


@app.get("/admin/api/overview")
def admin_platform_overview(request: Request, days: int = Query(default=30, ge=1, le=90)):
    get_platform_admin_user(request)
    try:
        overview = tracker.get_platform_admin_overview(int(time.time()), days=days)
    except (ValueError, TypeError):
        logger.exception("Unable to generate platform admin analytics")
        raise HTTPException(status_code=500, detail="Unable to load platform analytics.")

    return JSONResponse(
        content=overview,
        headers={
            "Cache-Control": "no-store, no-cache, must-revalidate, private",
            "Pragma": "no-cache",
            "X-Content-Type-Options": "nosniff",
        }
    )


def require_organization_access(
    request: Request,
    organization_id: int,
    allowed_roles=None
):
    """Authenticate a user and enforce active organization membership."""

    user = get_authenticated_user(request)

    if type(organization_id) is not int or organization_id <= 0:
        raise HTTPException(
            status_code=404,
            detail="Organization not found."
        )

    access = tracker.get_organization_member_access(
        organization_id,
        user["id"]
    )

    if (
        access is None
        or access["organization_status"] != "ACTIVE"
        or access["membership_status"] != "ACTIVE"
    ):
        raise HTTPException(
            status_code=404,
            detail="Organization not found."
        )

    if allowed_roles is not None:
        if access["role"] not in allowed_roles:
            raise HTTPException(
                status_code=403,
                detail="Insufficient organization permissions."
            )

    return {
        "user": user,
        "organization": access
    }


@app.post("/organizations", status_code=201)
def create_organization_endpoint(
    payload: OrganizationCreateRequest,
    request: Request
):
    user = get_authenticated_user(request)
    require_csrf(request)

    current_time = int(time.time())

    try:
        organization_id = tracker.create_organization(
            user["id"],
            payload.name,
            current_time
        )
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))

    return {
        "success": True,
        "organization": {
            "id": organization_id,
            "name": payload.name.strip(),
            "role": "OWNER",
            "status": "ACTIVE",
            "created_at": current_time
        }
    }


@app.get("/organizations")
def list_organizations_endpoint(request: Request):
    user = get_authenticated_user(request)

    organizations = tracker.get_user_organizations(user["id"])

    return {
        "success": True,
        "organizations": organizations
    }


@app.get("/organizations/{organization_id}")
def get_organization_details_endpoint(
    organization_id: int,
    request: Request
):
    access = require_organization_access(request, organization_id)

    organization = tracker.get_organization_details(organization_id)

    if organization is None:
        raise HTTPException(status_code=404, detail="Organization not found")

    return {
        "success": True,
        "organization": organization,
        "membership": {
            "user_id": access["user"]["id"],
            "role": access["organization"]["role"]
        }
    }


@app.get("/organizations/{organization_id}/members")
def list_organization_members_endpoint(
    organization_id: int,
    request: Request
):
    require_organization_access(request, organization_id)

    members = tracker.get_organization_members(organization_id)

    return {
        "success": True,
        "organization_id": organization_id,
        "members": members,
        "count": len(members)
    }


@app.post("/organizations/{organization_id}/invitations", status_code=201)
def create_organization_invitation_endpoint(
    organization_id: int,
    payload: OrganizationInvitationRequest,
    request: Request
):
    access = require_organization_access(
        request,
        organization_id,
        allowed_roles={"OWNER", "ADMINISTRATOR"}
    )

    require_csrf(request)

    current_time = int(time.time())

    try:
        invitation = tracker.create_organization_invitation(
            organization_id,
            access["user"]["id"],
            payload.email,
            payload.role,
            current_time,
            payload.expires_in_seconds
        )
    except PermissionError as error:
        raise HTTPException(status_code=403, detail=str(error))
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))

    return {
        "success": True,
        "invitation": invitation
    }


@app.post("/organizations/invitations/accept")
def accept_organization_invitation_endpoint(
    payload: OrganizationInvitationAcceptRequest,
    request: Request
):
    user = get_authenticated_user(request)
    require_csrf(request)

    current_time = int(time.time())

    try:
        result = tracker.accept_organization_invitation(
            user["id"],
            payload.token,
            current_time
        )
    except PermissionError as error:
        raise HTTPException(status_code=403, detail=str(error))
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))

    return {
        "success": True,
        "membership": result
    }


@app.delete("/organizations/{organization_id}/invitations/{invitation_id}")
def revoke_organization_invitation_endpoint(
    organization_id: int,
    invitation_id: int,
    request: Request
):
    access = require_organization_access(
        request,
        organization_id,
        allowed_roles={"OWNER", "ADMINISTRATOR"}
    )

    require_csrf(request)

    try:
        result = tracker.revoke_organization_invitation(
            organization_id,
            access["user"]["id"],
            invitation_id,
            int(time.time())
        )
    except PermissionError as error:
        raise HTTPException(status_code=403, detail=str(error))
    except ValueError as error:
        message = str(error)
        status_code = 404 if "does not exist" in message.lower() else 403
        raise HTTPException(status_code=status_code, detail=message)

    return {
        "success": True,
        "invitation": result
    }



@app.post("/organizations/{organization_id}/members/{member_user_id}/suspend")
def suspend_organization_member_endpoint(
    organization_id: int,
    member_user_id: int,
    request: Request
):
    access = require_organization_access(
        request,
        organization_id,
        allowed_roles={"OWNER", "ADMINISTRATOR"}
    )

    require_csrf(request)

    try:
        result = tracker.suspend_organization_member(
            organization_id,
            access["user"]["id"],
            member_user_id,
            int(time.time())
        )
    except ValueError as error:
        message = str(error)
        status_code = (
            404 if "does not exist" in message.lower() else 403
        )
        raise HTTPException(status_code=status_code, detail=message)

    return {
        "success": True,
        "membership": result
    }



@app.post("/organizations/{organization_id}/members/{member_user_id}/restore")
def restore_organization_member_endpoint(
    organization_id: int,
    member_user_id: int,
    request: Request
):
    access = require_organization_access(
        request,
        organization_id,
        allowed_roles={"OWNER", "ADMINISTRATOR"}
    )

    require_csrf(request)

    try:
        result = tracker.restore_organization_member(
            organization_id,
            access["user"]["id"],
            member_user_id,
            int(time.time())
        )
    except ValueError as error:
        message = str(error)
        status_code = (
            404 if "does not exist" in message.lower() else 403
        )
        raise HTTPException(status_code=status_code, detail=message)

    return {
        "success": True,
        "membership": result
    }



@app.delete("/organizations/{organization_id}/members/{member_user_id}")
def remove_organization_member_endpoint(
    organization_id: int,
    member_user_id: int,
    request: Request
):
    access = require_organization_access(
        request,
        organization_id,
        allowed_roles={"OWNER", "ADMINISTRATOR"}
    )

    require_csrf(request)

    try:
        result = tracker.remove_organization_member(
            organization_id,
            access["user"]["id"],
            member_user_id,
            int(time.time())
        )
    except ValueError as error:
        message = str(error)
        status_code = (
            404 if "does not exist" in message.lower() else 403
        )
        raise HTTPException(status_code=status_code, detail=message)

    return {
        "success": True,
        "membership": result
    }


def with_server_trust(transaction, user_id):
    """Replace any caller-asserted recipient trust with the server-side list (finding F-1).

    ``recipient_known`` is only True when the recipient is on the trusted-recipient
    list of the authenticated user (or of the API key's owner). Anonymous callers and
    AI agents can never mark a recipient as known by themselves.
    """
    if not isinstance(transaction, dict):
        return transaction
    trusted = False
    if type(user_id) is int and user_id > 0:
        trusted = tracker.is_trusted_recipient(
            user_id, transaction.get("network"), transaction.get("recipient_address")
        )
    result = dict(transaction)
    result["recipient_known"] = trusted
    return result


# ==========================================
# ACCESSSHIELD (Phase 3)
# ==========================================

from app import access_shield as access_shield_module
from app.chains import ChainError, get_adapter as default_chain_adapter

# Replaceable in tests with a factory that returns simulated chains.
chain_adapter_factory = default_chain_adapter
ACCESS_SHIELD_SCANS_PER_HOUR = 30


@app.post("/access-shield/scan")
def access_shield_scan(payload: dict[str, Any], request: Request):
    user = get_authenticated_user(request)
    require_csrf(request)
    network = payload.get("network")
    account = payload.get("account")
    try:
        adapter = chain_adapter_factory(network)
        account = adapter.validate_address(account)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))
    now = int(time.time())
    if tracker.count_recent_access_shield_scans(user["id"], now - 3600) >= ACCESS_SHIELD_SCANS_PER_HOUR:
        raise HTTPException(status_code=429, detail="AccessShield scan limit reached. Try again later.")
    try:
        result = access_shield_module.scan(adapter, account)
    except ChainError as error:
        raise HTTPException(status_code=502, detail=f"Chain lookup failed: {error}")
    previous = tracker.latest_access_shield_scan(user["id"], result["network"], result["account"])
    changes = access_shield_module.diff(previous["permissions"] if previous else None, result["permissions"])
    scan_id = tracker.save_access_shield_scan(
        user["id"], result["network"], result["account"], result["summary"],
        result["permissions"], changes, now
    )
    return {"success": True, "scan_id": scan_id, "scanned_at": now, **result, "changes": changes}


@app.get("/access-shield/scans")
def access_shield_scans(request: Request, limit: int = Query(default=50, ge=1, le=200)):
    user = get_authenticated_user(request)
    return {"success": True, "scans": tracker.list_access_shield_scans(user["id"], limit)}


@app.get("/access-shield/scans/{scan_id}")
def access_shield_scan_detail(scan_id: int, request: Request):
    user = get_authenticated_user(request)
    result = tracker.get_access_shield_scan(user["id"], scan_id)
    if result is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return {"success": True, "scan": result}


# ==========================================
# SENTINEL (Phase 4)
# ==========================================

from app import sentinel as sentinel_module


@app.post("/sentinel/watches")
def create_sentinel_watch(payload: dict[str, Any], request: Request):
    user = get_authenticated_user(request)
    require_csrf(request)
    try:
        adapter = chain_adapter_factory(payload.get("network"))
        account = adapter.validate_address(payload.get("account"))
        label = payload.get("label") or ""
        if not isinstance(label, str) or len(label) > 80:
            raise ValueError("label must be at most 80 characters")
        rules = sentinel_module.validate_rules(payload.get("rules"))
        webhook_url = sentinel_module.validate_webhook_url(payload.get("webhook_url"))
        email_alerts = payload.get("email_alerts", True)
        if type(email_alerts) is not bool:
            raise ValueError("email_alerts must be true or false")
        secret = sentinel_module.new_webhook_secret() if webhook_url else None
        watch_id = tracker.create_sentinel_watch(
            user["id"], adapter.network, account, label.strip(), rules, webhook_url, secret,
            email_alerts, int(time.time()), sentinel_module.MAX_WATCHES_PER_USER
        )
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))
    response = {"success": True, "id": watch_id, "network": adapter.network, "account": account, "rules": rules}
    if secret:
        response["webhook_secret"] = secret
        response["webhook_note"] = ("Store this secret now; it is shown once. Verify X-AgentGuard-Signature as "
                                    "HMAC-SHA256 of '<X-AgentGuard-Timestamp>.<body>'.")
    return response


@app.get("/sentinel/watches")
def list_sentinel_watches(request: Request):
    user = get_authenticated_user(request)
    watches = tracker.list_sentinel_watches(user["id"])
    for watch in watches:
        snapshot = watch.pop("last_snapshot")
        watch["last_balance"] = snapshot.get("balance") if snapshot else None
        watch["permissions_tracked"] = len(snapshot.get("permissions", [])) if snapshot else None
    return {"success": True, "watches": watches, "limit": sentinel_module.MAX_WATCHES_PER_USER}


@app.delete("/sentinel/watches/{watch_id}")
def delete_sentinel_watch(watch_id: int, request: Request):
    user = get_authenticated_user(request)
    require_csrf(request)
    if not tracker.delete_sentinel_watch(user["id"], watch_id):
        raise HTTPException(status_code=404, detail="Watch not found.")
    return {"success": True}


@app.get("/sentinel/alerts")
def list_sentinel_alerts(request: Request, unacknowledged: bool = False,
                         limit: int = Query(default=100, ge=1, le=500)):
    user = get_authenticated_user(request)
    return {"success": True, "alerts": tracker.list_sentinel_alerts(user["id"], unacknowledged, limit)}


@app.post("/sentinel/alerts/{alert_id}/acknowledge")
def acknowledge_sentinel_alert(alert_id: int, request: Request):
    user = get_authenticated_user(request)
    require_csrf(request)
    if not tracker.acknowledge_sentinel_alert(user["id"], alert_id, int(time.time())):
        raise HTTPException(status_code=404, detail="Alert not found.")
    return {"success": True}


@app.get("/sentinel/status")
def sentinel_status(request: Request):
    get_authenticated_user(request)
    heartbeat = tracker.get_sentinel_heartbeat()
    now = int(time.time())
    healthy = bool(heartbeat) and now - heartbeat["last_run_at"] <= 3 * 600
    return {"success": True, "worker": heartbeat, "healthy": healthy,
            "note": None if heartbeat else "The Sentinel worker has not run yet. Start: python -m app.sentinel_worker"}


@app.get("/trusted-recipients")
def list_trusted_recipients(request: Request):
    user = get_authenticated_user(request)
    return {"success": True, "trusted_recipients": tracker.list_trusted_recipients(user["id"])}


@app.post("/trusted-recipients")
def add_trusted_recipient(payload: dict[str, Any], request: Request):
    user = get_authenticated_user(request)
    require_csrf(request)
    try:
        network = payload.get("network")
        address = payload.get("recipient_address")
        if not isinstance(network, str) or not isinstance(address, str):
            raise ValueError("network and recipient_address are required")
        address = address.strip().lower()
        validate_recipient_address(network.strip().lower(), address)
        recipient_id = tracker.add_trusted_recipient(
            user["id"], network, address, payload.get("label", ""), int(time.time())
        )
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))
    return {"success": True, "id": recipient_id}


@app.delete("/trusted-recipients/{recipient_id}")
def remove_trusted_recipient(recipient_id: int, request: Request):
    user = get_authenticated_user(request)
    require_csrf(request)
    try:
        removed = tracker.remove_trusted_recipient(user["id"], recipient_id)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))
    if not removed:
        raise HTTPException(status_code=404, detail="Trusted recipient not found.")
    return {"success": True}


@app.post("/auth/login")
def login_user(payload: LoginRequest, response: Response, request: Request):
    enforce_login_rate_limit(request, payload.email)
    user = tracker.get_user_by_email(payload.email.strip().lower())

    if not user or not verify_password(
        payload.password,
        user["password_hash"],
        user["password_salt"]
    ):
        record_login_failure(request, payload.email)
        raise HTTPException(
            status_code=401,
            detail="Invalid email or password."
        )

    if not user["email_verified"]:
        raise HTTPException(
            status_code=403,
            detail="Please verify your email before logging in."
        )

    current_time = int(time.time())
    session_token = generate_session_token()

    tracker.create_user_session(
        user["id"],
        hash_token(session_token),
        current_time,
        current_time + SESSION_DURATION_SECONDS
    )

    secure_cookie = os.getenv("AGENTGUARD_COOKIE_SECURE", "true").lower() == "true"

    csrf_token = new_csrf_token()
    response.set_cookie(
        key="agentguard_csrf", value=csrf_token, max_age=SESSION_DURATION_SECONDS,
        httponly=False, secure=secure_cookie, samesite="lax", path="/"
    )
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=session_token,
        max_age=SESSION_DURATION_SECONDS,
        httponly=True,
        secure=secure_cookie,
        samesite="lax",
        path="/"
    )

    return {
        "success": True,
        "message": "Login successful.",
        "user": {
            "id": user["id"],
            "email": user["email"],
            "email_verified": bool(user["email_verified"])
        }
    }


@app.post("/auth/logout")
def logout_user(request: Request, response: Response):
    require_csrf(request)
    session_token = request.cookies.get(SESSION_COOKIE_NAME)

    if session_token:
        tracker.revoke_user_session(
            hash_token(session_token),
            int(time.time())
        )

    response.delete_cookie(key="agentguard_csrf", path="/", secure=os.getenv("AGENTGUARD_COOKIE_SECURE", "true").lower() == "true", samesite="lax")
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        httponly=True,
        secure=os.getenv("AGENTGUARD_COOKIE_SECURE", "true").lower() == "true",
        samesite="lax"
    )

    return {
        "success": True,
        "message": "Logged out successfully."
    }



@app.post("/auth/approval-key")
def create_personal_approval_key(request: Request):
    user = get_authenticated_user(request)
    require_csrf(request)
    if user.get("approval_key_hash"):
        raise HTTPException(status_code=409, detail="An Approval Key already exists. Use email recovery to replace it.")
    raw_key = generate_approval_key()
    if not tracker.set_user_approval_key(user["id"], hash_token(raw_key), int(time.time())):
        raise HTTPException(status_code=400, detail="Could not create Approval Key.")
    return {"success": True, "approval_key": raw_key, "warning": "Copy this key now. It cannot be displayed again."}


@app.post("/auth/approval-key/recovery")
def request_approval_key_recovery(payload: ApprovalKeyRecoveryRequest):
    email = payload.email.strip().lower()
    user = tracker.get_user_by_email(email)
    # Always return the same response to prevent account enumeration.
    if user and user.get("email_verified"):
        now = int(time.time())
        token = generate_session_token()
        tracker.create_account_token(user["id"], hash_token(token), "APPROVAL_KEY_RECOVERY", now, now + 1800)
        try:
            send_approval_key_recovery_email(email, token)
        except Exception:
            # Do not reveal whether an account exists or mail delivery failed.
            pass
    return {"success": True, "message": "If a verified account exists, recovery instructions have been sent."}


@app.post("/auth/approval-key/recover")
def recover_approval_key(payload: EmailVerificationRequest):
    token_hash = hash_token(payload.token)
    now = int(time.time())
    token_record = tracker.get_valid_account_token(token_hash, "APPROVAL_KEY_RECOVERY", now)
    if not token_record or not tracker.consume_account_token(token_hash, "APPROVAL_KEY_RECOVERY", now):
        raise HTTPException(status_code=400, detail="Recovery token is invalid, expired, or already used.")
    raw_key = generate_approval_key()
    if not tracker.set_user_approval_key(token_record["user_id"], hash_token(raw_key), now):
        raise HTTPException(status_code=400, detail="Could not replace Approval Key.")
    tracker.revoke_all_user_sessions(token_record["user_id"], now)
    return {"success": True, "approval_key": raw_key, "warning": "Your previous key is invalid. Copy this replacement now and log in again."}


@app.post("/auth/password-reset/request")
def request_password_reset(payload: dict):
    email = payload.get("email", "")
    if not isinstance(email, str):
        email = ""
    email = email.strip().lower()

    user = tracker.get_user_by_email(email) if email else None

    # Same response for existing and unknown accounts.
    if user and user.get("email_verified"):
        now = int(time.time())
        token = generate_session_token()

        tracker.create_account_token(
            user["id"],
            hash_token(token),
            "PASSWORD_RESET",
            now,
            now + 1800
        )

        try:
            send_password_reset_email(email, token)
        except Exception:
            pass

    return {
        "success": True,
        "message": "If a verified account exists, password reset instructions have been sent."
    }


@app.post("/auth/password-reset/complete")
def complete_password_reset(payload: dict):
    token = payload.get("token")
    password = payload.get("password")

    if not isinstance(token, str) or not 20 <= len(token) <= 200:
        raise HTTPException(
            status_code=400,
            detail="Reset token is invalid or expired."
        )

    if not isinstance(password, str) or not 12 <= len(password) <= 128:
        raise HTTPException(
            status_code=400,
            detail="Password must contain between 12 and 128 characters."
        )

    token_hash = hash_token(token)
    now = int(time.time())

    token_record = tracker.get_valid_account_token(
        token_hash,
        "PASSWORD_RESET",
        now
    )

    if not token_record:
        raise HTTPException(
            status_code=400,
            detail="Reset token is invalid, expired, or already used."
        )

    password_hash, password_salt = hash_password(password)

    if not tracker.consume_account_token(
        token_hash,
        "PASSWORD_RESET",
        now
    ):
        raise HTTPException(
            status_code=400,
            detail="Reset token is invalid, expired, or already used."
        )

    updated = tracker.update_user_password(
        token_record["user_id"],
        password_hash,
        password_salt,
        now
    )

    if not updated:
        raise HTTPException(
            status_code=500,
            detail="Could not update password. Request a new reset link."
        )

    tracker.revoke_all_user_sessions(token_record["user_id"], now)

    return {
        "success": True,
        "message": "Password updated successfully. Please log in again."
    }

@app.get("/auth/me")
def current_user(request: Request):
    user = get_authenticated_user(request)

    return {
        "id": user["id"],
        "email": user["email"],
        "email_verified": bool(user["email_verified"])
    }


# ==========================================
# DEVELOPER API KEY MANAGEMENT
# ==========================================

@app.post("/developer/api-keys")
def create_developer_api_key(payload: dict[str, Any], request: Request):
    user = get_authenticated_user(request)
    require_csrf(request)

    name = payload.get("name")

    if not isinstance(name, str) or not name.strip() or len(name.strip()) > 80:
        raise HTTPException(
            status_code=422,
            detail="API key name must contain 1 to 80 characters."
        )

    raw_key = "ag_live_" + generate_session_token()
    key_hash = hash_token(raw_key)
    key_prefix = raw_key[:16]

    try:
        key_id = tracker.create_developer_api_key(
            user["id"],
            name.strip(),
            key_hash,
            key_prefix,
            int(time.time())
        )
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))

    return {
        "success": True,
        "id": key_id,
        "name": name.strip(),
        "api_key": raw_key,
        "key_prefix": key_prefix,
        "warning": "Copy this API key now. It cannot be displayed again."
    }


@app.get("/agent-policy-templates")
def list_agent_policy_templates():
    return {"success": True, "templates": AGENT_POLICY_TEMPLATES}


@app.get("/developer/api-keys/{key_id}/activity")
def get_agent_activity(key_id: int, request: Request, limit: int = Query(default=100, ge=1, le=500)):
    user = get_authenticated_user(request)
    if not any(item["id"] == key_id for item in tracker.list_developer_api_keys(user["id"])):
        raise HTTPException(status_code=404, detail="API key not found.")
    activity = tracker.list_agent_activity(key_id, limit)
    summary = {}
    for item in activity:
        summary[item["gateway_status"]] = summary.get(item["gateway_status"], 0) + 1
    return {"success": True, "activity": activity, "summary": summary}


@app.get("/developer/api-keys/{key_id}/policy")
def get_agent_key_policy(key_id: int, request: Request):
    user = get_authenticated_user(request)
    keys = tracker.list_developer_api_keys(user["id"])
    if not any(item["id"] == key_id for item in keys):
        raise HTTPException(status_code=404, detail="API key not found.")
    policy = tracker.get_agent_policy(key_id, user_id=user["id"])
    today = int(time.time()) // 86400
    return {
        "success": True,
        "policy": policy,
        "permitted_volume_today": tracker.get_agent_permitted_volume(key_id, today),
    }


@app.put("/developer/api-keys/{key_id}/policy")
def set_agent_key_policy(key_id: int, payload: dict[str, Any], request: Request):
    user = get_authenticated_user(request)
    require_csrf(request)
    template = payload.get("template")
    if template is not None:
        if template not in AGENT_POLICY_TEMPLATES:
            raise HTTPException(status_code=400, detail="Unknown policy template.")
        payload = dict(AGENT_POLICY_TEMPLATES[template]["policy"])
    try:
        updated = tracker.set_agent_policy(
            user["id"],
            key_id,
            max_transaction_amount=payload.get("max_transaction_amount"),
            daily_limit=payload.get("daily_limit"),
            allowed_networks=payload.get("allowed_networks"),
            always_require_approval=payload.get("always_require_approval", False),
            updated_at=int(time.time()),
        )
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))
    if not updated:
        raise HTTPException(status_code=404, detail="API key not found.")
    return {"success": True, "policy": tracker.get_agent_policy(key_id, user_id=user["id"])}


@app.get("/developer/api-keys")
def list_developer_api_keys(request: Request):
    user = get_authenticated_user(request)

    return {
        "success": True,
        "api_keys": tracker.list_developer_api_keys(user["id"])
    }


@app.get("/developer/analytics")
def developer_api_analytics(
    request: Request,
    limit: int = Query(default=50, ge=1, le=200),
    api_key_id: int | None = Query(default=None, ge=1)
):
    user = get_authenticated_user(request)

    analytics = tracker.get_developer_api_analytics(
        user_id=user["id"],
        limit=limit,
        api_key_id=api_key_id
    )

    return {
        "success": True,
        "analytics": analytics
    }


@app.delete("/developer/api-keys/{key_id}")
def revoke_developer_api_key(key_id: int, request: Request):
    user = get_authenticated_user(request)
    require_csrf(request)

    revoked = tracker.revoke_developer_api_key(
        user["id"],
        key_id,
        int(time.time())
    )

    if not revoked:
        raise HTTPException(
            status_code=404,
            detail="API key not found or already revoked."
        )

    return {
        "success": True,
        "message": "API key revoked successfully."
    }




# NEAR WALLET BEHAVIOUR INTELLIGENCE
@app.post("/near/accounts/{account_id}/behavior")
def inspect_wallet_behavior(
    request: Request,
    account_id: str,
    payload: dict[str, Any],
    network: str = "mainnet"
):
    """Analyse supplied finalized NEAR transactions without executing them."""

    user = get_authenticated_user(request)
    require_csrf(request)

    if not isinstance(network, str) or network not in ("mainnet", "testnet"):
        raise HTTPException(
            status_code=400,
            detail="Network must be mainnet or testnet"
        )

    transactions = payload.get("transactions")

    if not isinstance(transactions, list):
        raise HTTPException(
            status_code=400,
            detail="transactions must be a list"
        )

    if not 1 <= len(transactions) <= 20:
        raise HTTPException(
            status_code=400,
            detail="Supply between 1 and 20 transactions"
        )

    try:
        client = NearRPCClient(network=network)

        # Validate the wallet being investigated.
        normalized_account_id = client.validate_account_id(account_id)

        analyses = []
        seen_hashes = set()

        for item in transactions:
            if not isinstance(item, dict):
                raise ValueError("Each transaction must be an object")

            tx_hash = item.get("transaction_hash")
            sender_account_id = item.get("sender_account_id")

            if not isinstance(tx_hash, str) or not tx_hash.strip():
                raise ValueError(
                    "Every transaction needs a transaction_hash"
                )

            if not isinstance(sender_account_id, str) or not sender_account_id.strip():
                raise ValueError(
                    "Every transaction needs a sender_account_id"
                )

            # Validate both fields before making the RPC request.
            tx_hash = client.validate_transaction_hash(tx_hash.strip())
            sender_account_id = client.validate_account_id(
                sender_account_id.strip()
            )

            if tx_hash in seen_hashes:
                raise ValueError(
                    "Duplicate transaction hashes are not allowed"
                )

            seen_hashes.add(tx_hash)

            transaction_data = client.get_transaction(
                tx_hash,
                sender_account_id
            )

            analysis = analyze_near_transaction(transaction_data)

            if analysis.get("network") != network:
                raise ValueError(
                    "Transaction network does not match request"
                )

            analyses.append(analysis)

        result = analyze_wallet_behavior(
            normalized_account_id,
            analyses
        )

        result["network"] = network
        result["inspection_only"] = True
        result["execution_performed"] = False
        result["transaction_signed"] = False
        result["transaction_broadcast"] = False

        history_id = tracker.save_wallet_behavior_report(
            normalized_account_id,
            network,
            result,
            owner_user_id=user["id"]
        )
        result["history_id"] = history_id

        return result

    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    except NearRPCError as exc:
        raise HTTPException(status_code=502, detail=str(exc))



# NEAR WALLET BEHAVIOUR HISTORY
@app.get("/near/accounts/{account_id}/behavior/history")
def get_wallet_behavior_history(
    request: Request,
    account_id: str,
    network: str = "mainnet",
    limit: int = Query(default=20, ge=1, le=100)
):
    user = get_authenticated_user(request)

    try:
        client = NearRPCClient(network=network)
        normalized_account_id = client.validate_account_id(account_id)

        history = tracker.get_wallet_behavior_history(
            normalized_account_id,
            network,
            limit,
            owner_user_id=user["id"]
        )

        return {
            "success": True,
            "account_id": normalized_account_id,
            "network": network,
            "count": len(history),
            "history": history
        }

    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/near/behavior/report/{report_id}")
def get_wallet_behavior_history_report(report_id: int, request: Request):
    user = get_authenticated_user(request)
    try:
        report = tracker.get_wallet_behavior_report(
            report_id,
            owner_user_id=user["id"]
        )
        if report is None:
            raise HTTPException(
                status_code=404,
                detail="Investigation report not found"
            )

        return {"success": True, "record": report}

    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/near/behavior/history/compare")
def compare_wallet_behavior_reports(
    request: Request,
    first_id: int = Query(..., ge=1),
    second_id: int = Query(..., ge=1)
):
    user = get_authenticated_user(request)
    if first_id == second_id:
        raise HTTPException(
            status_code=400,
            detail="Choose two different investigation reports"
        )

    first = tracker.get_wallet_behavior_report(
        first_id,
        owner_user_id=user["id"]
    )
    second = tracker.get_wallet_behavior_report(
        second_id,
        owner_user_id=user["id"]
    )

    if first is None or second is None:
        raise HTTPException(
            status_code=404,
            detail="One or both investigation reports were not found"
        )

    if (
        first["account_id"] != second["account_id"]
        or first["network"] != second["network"]
    ):
        raise HTTPException(
            status_code=400,
            detail="Reports must belong to the same wallet and network"
        )

    return {
        "success": True,
        "comparison_scope": "TWO_SAVED_SAMPLE_BASED_INVESTIGATIONS",
        "account_id": first["account_id"],
        "network": first["network"],
        "older": {
            "id": first["id"],
            "created_at": first["created_at"],
            "risk_score": first["risk_score"],
            "risk_level": first["risk_level"],
            "threat_verdict": first["report"].get("threat_verdict", "NOT_DETERMINED"),
            "transaction_count": first["transaction_count"]
        },
        "newer": {
            "id": second["id"],
            "created_at": second["created_at"],
            "risk_score": second["risk_score"],
            "risk_level": second["risk_level"],
            "threat_verdict": second["report"].get("threat_verdict", "NOT_DETERMINED"),
            "transaction_count": second["transaction_count"]
        },
        "changes": {
            "risk_score": second["risk_score"] - first["risk_score"],
            "transaction_count": (
                second["transaction_count"] - first["transaction_count"]
            ),
            "risk_level_changed": (
                first["risk_level"] != second["risk_level"]
            ),
            "threat_verdict_changed": (
                first["report"].get("threat_verdict", "NOT_DETERMINED") !=
                second["report"].get("threat_verdict", "NOT_DETERMINED")
            )
        },
        "notice": (
            "This compares two supplied transaction samples. "
            "It does not establish continuous wallet monitoring."
        )
    }


