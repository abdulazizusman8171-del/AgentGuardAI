"""AgentGuard Authorization Engine (AAE) v1: EIP-712 intent authorization.

This module verifies wallet signatures only. It never signs, broadcasts, or
executes blockchain transactions.
"""
import hashlib
import json
import re
import secrets
import time
from decimal import Decimal, InvalidOperation



class AuthorizationError(ValueError):
    pass


class WalletAuthorization:
    DOMAIN_NAME = "AgentGuardAI"
    DOMAIN_VERSION = "1"
    SUPPORTED_CHAIN_IDS = {97}  # BNB Smart Chain Testnet in this release
    DEFAULT_LIFETIME = 300

    def __init__(self, storage, lifetime=DEFAULT_LIFETIME):
        if not isinstance(lifetime, int) or isinstance(lifetime, bool) or not 30 <= lifetime <= 900:
            raise ValueError("Authorization lifetime must be between 30 and 900 seconds")
        self.storage = storage
        self.lifetime = lifetime

    @staticmethod
    def _checksum_address(address):
        if not isinstance(address, str) or not re.fullmatch(r"0x[0-9a-fA-F]{40}", address):
            raise AuthorizationError("A valid EVM wallet address is required")
        # Account checksum validation/recovery is performed by eth-account.
        return address.lower()

    @staticmethod
    def _canonical_intent(transaction, wallet_address, chain_id):
        if not isinstance(transaction, dict):
            raise AuthorizationError("Transaction must be an object")
        if type(chain_id) is not int or chain_id not in WalletAuthorization.SUPPORTED_CHAIN_IDS:
            raise AuthorizationError("Unsupported chain for AAE v1")
        network = str(transaction.get("network", "")).strip().lower()
        asset = str(transaction.get("asset", "NATIVE")).upper()
        if network != "bnb" or asset not in {"BNB", "NATIVE"}:
            raise AuthorizationError("AAE v1 currently supports native BNB on BNB testnet only")
        if transaction.get("unlimited_approval") is True:
            raise AuthorizationError("AAE v1 supports native BNB transfers only; token approval authorization is not supported")
        recipient = WalletAuthorization._checksum_address(transaction.get("recipient_address"))
        amount = transaction.get("amount")
        try:
            amount_decimal = Decimal(str(amount))
            if not amount_decimal.is_finite():
                raise AuthorizationError("A finite BNB amount is required")
            amount_wei_decimal = amount_decimal * Decimal(10**18)
            if amount_wei_decimal != amount_wei_decimal.to_integral_value():
                raise AuthorizationError("Transaction amount has more precision than wei supports")
            amount_wei = int(amount_wei_decimal)
        except (InvalidOperation, TypeError, OverflowError):
            raise AuthorizationError("A valid BNB amount is required")
        if amount_wei <= 0:
            raise AuthorizationError("Transaction amount must be positive")
        calldata = transaction.get("calldata", "0x")
        if calldata != "0x":
            raise AuthorizationError(
                "AAE v1 supports native BNB transfers only; contract calldata is not supported"
            )
        calldata_hash = "0x" + hashlib.sha256(b"").hexdigest()
        return {
            "chainId": chain_id,
            "wallet": WalletAuthorization._checksum_address(wallet_address),
            "recipient": recipient,
            "amountWei": str(amount_wei),
            "asset": "BNB",
            "calldataHash": calldata_hash,
        }

    @staticmethod
    def _intent_hash(intent):
        raw = json.dumps(intent, sort_keys=True, separators=(",", ":")).encode()
        return hashlib.sha256(raw).hexdigest()

    def issue(self, transaction, wallet_address, user_id, session_id, chain_id=97, now=None):
        now = int(time.time()) if now is None else int(now)
        if type(session_id) is not int or session_id <= 0:
            raise AuthorizationError("A valid authenticated session is required")
        intent = self._canonical_intent(transaction, wallet_address, chain_id)
        nonce = "0x" + secrets.token_hex(32)
        expires_at = now + self.lifetime
        intent_hash = self._intent_hash(intent)
        self.storage.create_wallet_authorization_nonce(
            nonce_hash=hashlib.sha256(nonce.encode()).hexdigest(),
            user_id=user_id,
            wallet_address=intent["wallet"],
            chain_id=chain_id,
            intent_hash=intent_hash,
            created_at=now,
            expires_at=expires_at,
            session_id=session_id,
        )
        typed_data = self._typed_data(intent, nonce, expires_at)
        return {"authorization": typed_data, "nonce": nonce, "expires_at": expires_at,
                "message": "Sign this exact transaction intent in your wallet. AgentGuardAI will not request your private key."}

    def _typed_data(self, intent, nonce, expires_at):
        return {
            "types": {
                "EIP712Domain": [
                    {"name": "name", "type": "string"},
                    {"name": "version", "type": "string"},
                    {"name": "chainId", "type": "uint256"},
                ],
                "TransactionIntent": [
                    {"name": "wallet", "type": "address"},
                    {"name": "recipient", "type": "address"},
                    {"name": "amountWei", "type": "uint256"},
                    {"name": "asset", "type": "string"},
                    {"name": "calldataHash", "type": "bytes32"},
                    {"name": "nonce", "type": "bytes32"},
                    {"name": "expiresAt", "type": "uint256"},
                ],
            },
            "primaryType": "TransactionIntent",
            "domain": {"name": self.DOMAIN_NAME, "version": self.DOMAIN_VERSION, "chainId": intent["chainId"]},
            "message": {**intent, "amountWei": int(intent["amountWei"]), "nonce": nonce,
                        "expiresAt": expires_at},
        }

    def verify_signature(self, transaction, wallet_address, user_id, nonce, expires_at, signature,
                         chain_id=97, now=None):
        """Verify EIP-712 signature and intent without consuming the nonce."""
        now = int(time.time()) if now is None else int(now)
        if type(chain_id) is not int or chain_id not in self.SUPPORTED_CHAIN_IDS:
            raise AuthorizationError("Unsupported chain for AAE v1")
        if not isinstance(nonce, str) or not re.fullmatch(r"0x[0-9a-fA-F]{64}", nonce):
            raise AuthorizationError("Invalid authorization nonce")
        if type(expires_at) is not int or expires_at <= now:
            raise AuthorizationError("Wallet authorization has expired")
        if not isinstance(signature, str):
            raise AuthorizationError("A valid 65-byte wallet signature is required")
        signature_hex = signature[2:] if signature.startswith(("0x", "0X")) else signature
        if not re.fullmatch(r"[0-9a-fA-F]{130}", signature_hex):
            raise AuthorizationError("A valid 65-byte wallet signature is required")
        signature = "0x" + signature_hex
        intent = self._canonical_intent(transaction, wallet_address, chain_id)
        expected_hash = self._intent_hash(intent)
        typed_data = self._typed_data(intent, nonce, expires_at)
        try:
            from eth_account import Account
            from eth_account.messages import encode_typed_data
            signable = encode_typed_data(full_message=typed_data)
            recovered = Account.recover_message(signable, signature=signature)
        except ImportError as exc:
            raise AuthorizationError("EIP-712 verification dependency is unavailable") from exc
        except Exception as exc:
            raise AuthorizationError("Wallet signature could not be verified") from exc
        if recovered.lower() != intent["wallet"]:
            raise AuthorizationError("Wallet signature does not match the transaction wallet")
        return {
            "authorized": True,
            "wallet_address": intent["wallet"],
            "chain_id": chain_id,
            "intent_hash": expected_hash,
            "nonce_hash": hashlib.sha256(nonce.encode()).hexdigest(),
            "expires_at": expires_at,
            "user_id": user_id,
            "nonce_consumed": False,
        }

    def verify_and_consume(self, transaction, wallet_address, user_id, session_id,
                           nonce, expires_at, signature, chain_id=97, now=None):
        """Backward-compatible one-step verifier used by legacy callers/tests."""
        verified = self.verify_signature(
            transaction, wallet_address, user_id, nonce, expires_at, signature,
            chain_id=chain_id, now=now
        )
        current_time = int(time.time()) if now is None else int(now)
        consumed = self.storage.consume_wallet_authorization_nonce(
            nonce_hash=verified["nonce_hash"],
            user_id=user_id,
            wallet_address=verified["wallet_address"],
            chain_id=verified["chain_id"],
            intent_hash=verified["intent_hash"],
            expires_at=verified["expires_at"],
            now=current_time,
            session_id=session_id,
        )
        if not consumed:
            raise AuthorizationError("Authorization nonce is invalid, expired, mismatched, or already used")
        verified["nonce_consumed"] = True
        return verified
