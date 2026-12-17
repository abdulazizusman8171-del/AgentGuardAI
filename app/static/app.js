const form = document.getElementById("transaction-form");
const button = document.getElementById("evaluate-button");
const loading = document.getElementById("loading");
const results = document.getElementById("results");
const errorMessage = document.getElementById("error-message");
let aaeConnectedWallet = "";
let aaeLastAssessedTransaction = null;

form.addEventListener("submit", async function (event) {
    event.preventDefault();

    errorMessage.classList.add("hidden");
    results.classList.add("hidden");
    loading.classList.remove("hidden");

    button.disabled = true;
    button.textContent = "Evaluating...";

    // A new inspection invalidates any previous authorization snapshot. The
    // wallet may only sign the exact transaction most recently assessed.
    aaeLastAssessedTransaction = null;
    const amountInput = document.getElementById("amount");
    const rawAmount = amountInput.value.trim();
    const selectedNetwork = document.getElementById("network").value;
    if (selectedNetwork === "bnb" && (!rawAmount || !Number.isFinite(Number(rawAmount)) || Number(rawAmount) <= 0)) {
        loading.classList.add("hidden");
        errorMessage.textContent = "Enter a valid positive BNB amount before inspection.";
        errorMessage.classList.remove("hidden");
        button.disabled = false;
        button.textContent = "Evaluate Transaction";
        return;
    }

    const transaction = {
        transaction_id: document.getElementById("transaction_id").value.trim(),
        amount: Number(rawAmount),
        network: selectedNetwork,
        wallet_address: selectedNetwork === "bnb" ? aaeConnectedWallet : undefined,
        asset: selectedNetwork === "bnb" ? "BNB" : undefined,
        calldata: selectedNetwork === "bnb" ? "0x" : undefined,
        recipient_address: document.getElementById("recipient_address").value.trim(),
        recipient_known: document.getElementById("recipient_known").checked,
        new_contract: document.getElementById("new_contract").checked,
        unlimited_approval: document.getElementById("unlimited_approval").checked
    };

    try {
        if (selectedNetwork === "bnb" && transaction.unlimited_approval) {
            throw new Error("AAE v1 currently supports native BNB transfers only. Token approval simulations are not supported yet; clear Unlimited token approval or use a future token-approval module.");
        }
        if (transaction.network === "bnb" && !transaction.wallet_address) {
            throw new Error("Connect a wallet on BNB Smart Chain Testnet before inspecting BNB transactions.");
        }
        if (transaction.recipient_known) {
            await saveTrustedRecipient(transaction.network, transaction.recipient_address);
        }

        const response = await fetch("/intelligence", {
            method: "POST",
            credentials: "same-origin",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify(transaction)
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.detail || "Transaction evaluation failed.");
        }

        displayResults(data);
        if (selectedNetwork === "bnb") {
            // Preserve the exact assessed payload for the later wallet step.
            // Restore the amount input as well, so browser/wizard UI changes
            // cannot leave the signing panel with an empty amount field.
            amountInput.value = String(transaction.amount);
            aaeLastAssessedTransaction = Object.freeze({ ...transaction });
            aaeSetStatus("Assessment complete. Wallet authorization will use these exact assessed transaction details.", "success");
        }

    } catch (error) {
        errorMessage.textContent = error.message;
        errorMessage.classList.remove("hidden");

    } finally {
        loading.classList.add("hidden");
        button.disabled = false;
        button.textContent = "Evaluate Transaction";
    }
});


function displayResults(data) {
    const report = data.security_report;
    const intelligence = data.intelligence;
    const findings = intelligence.findings || [];

    document.getElementById("risk-score").textContent =
        report.risk_score + "/100";

    document.getElementById("decision").textContent =
        report.decision;

    document.getElementById("finding-count").textContent =
        findings.length;

    document.getElementById("summary").textContent =
        intelligence.summary;

    const intelligenceContainer =
        document.getElementById("intelligence-results");

    intelligenceContainer.replaceChildren();

    const severityCounts = intelligence.severity_counts || {
        CRITICAL: findings.filter(f => f.severity === "CRITICAL").length,
        HIGH: findings.filter(f => f.severity === "HIGH").length,
        MEDIUM: findings.filter(f => f.severity === "MEDIUM").length
    };

    const severityGrid = document.createElement("div");
    severityGrid.className = "result-grid severity-grid";

    ["CRITICAL", "HIGH", "MEDIUM"].forEach(function (level) {
        const card = document.createElement("div");
        card.className = "result-card severity-card severity-" + level.toLowerCase();

        const label = document.createElement("p");
        label.textContent = level + " Findings";

        const count = document.createElement("h2");
        count.textContent = severityCounts[level] ?? 0;

        card.append(label, count);
        severityGrid.appendChild(card);
    });

    intelligenceContainer.appendChild(severityGrid);

    const heading = document.createElement("h3");
    heading.textContent = "Security Findings";
    intelligenceContainer.appendChild(heading);

    if (findings.length === 0) {
        const message = document.createElement("p");
        message.textContent = "No security findings detected.";
        intelligenceContainer.appendChild(message);
    }

    findings.forEach(function (finding) {
        const card = document.createElement("div");
        card.className = "finding";

        const title = document.createElement("h4");
        title.textContent =
            finding.reason || finding.title || "Security finding";

        const severity = document.createElement("p");
        severity.textContent = "Severity: " + finding.severity;

        const explanation = document.createElement("p");
        explanation.textContent = finding.explanation;

        const recommendation = document.createElement("p");
        recommendation.textContent =
            "Recommendation: " + finding.recommendation;

        card.append(title, severity, explanation, recommendation);
        intelligenceContainer.appendChild(card);
    });

    const executionStatus = document.getElementById("execution-status");
    if (executionStatus) {
        executionStatus.textContent = "NOT EXECUTED";
    }

    const preflightPanel = document.getElementById("bnb-preflight-panel");
    const preflightResults = document.getElementById("bnb-preflight-results");
    const preflight = data.bnb_v7_preflight || report.bnb_v7_preflight;

    if (preflightPanel && preflightResults) {
        preflightResults.replaceChildren();

        if (preflight) {
            preflightPanel.classList.remove("hidden");

            const status = document.createElement("p");
            status.textContent = preflight.passed
                ? "BNB V7 preflight: PASSED"
                : "BNB V7 preflight: BLOCKED";

            preflightResults.appendChild(status);

            (preflight.reasons || []).forEach(function (reason) {
                const item = document.createElement("p");
                item.textContent = reason;
                preflightResults.appendChild(item);
            });
        } else {
            preflightPanel.classList.add("hidden");
        }
    }

    results.classList.remove("hidden");

    results.scrollIntoView({
        behavior: "smooth",
        block: "start"
    });
}
// ==========================================
// TRANSACTION HISTORY
// ==========================================

const historyList = document.getElementById("historyList");
const refreshHistoryButton = document.getElementById("refreshHistory");

async function loadTransactionHistory() {
    if (!historyList) return;
    historyList.textContent = "Loading your private transaction history...";

    try {
        const response = await fetch("/transactions/history?limit=50", {
            credentials: "same-origin",
            headers: { "Accept": "application/json" }
        });
        const data = await response.json();

        if (response.status === 401) {
            historyList.textContent = "Log in to view your private transaction history. Public/anonymous assessments are not shown here.";
            return;
        }
        if (!response.ok) {
            throw new Error(data.detail || "Could not load transaction history.");
        }

        historyList.replaceChildren();

        if (!data.transactions || data.transactions.length === 0) {
            historyList.textContent = "No transaction assessments found yet.";
            return;
        }

        data.transactions.forEach(function (transaction) {
            const item = document.createElement("div");
            item.className = "record-item assessment-record";

            const details = document.createElement("div");
            details.className = "record-details";

            const title = document.createElement("h3");
            title.textContent = transaction.transaction_id;

            const summary = document.createElement("p");
            summary.textContent =
                "Network: " + transaction.network.toUpperCase() +
                " | Amount: " + transaction.amount;

            const risk = document.createElement("p");
            risk.textContent = "Risk score: " + transaction.risk_score + "/100";

            const recipient = document.createElement("p");
            recipient.textContent =
                "Recipient: " + (transaction.recipient_address || "Not provided");

            const date = document.createElement("p");
            date.textContent =
                "Assessed: " + (transaction.assessed_at || "Date unavailable");

            const reasons = document.createElement("p");
            reasons.textContent =
                "Reasons: " +
                (Array.isArray(transaction.reasons) && transaction.reasons.length
                    ? transaction.reasons.join("; ")
                    : "No security concerns detected.");

            const badges = document.createElement("div");
            badges.className = "assessment-badges";

            const decision = document.createElement("span");
            decision.className =
                "status-badge decision-" +
                String(transaction.decision).toLowerCase();
            decision.textContent = transaction.decision;

            const execution = document.createElement("span");
            execution.className =
                "status-badge execution-" +
                String(transaction.execution_status).toLowerCase();
            execution.textContent = transaction.execution_status.replaceAll("_", " ");

            badges.append(decision, execution);
            details.append(title, summary, risk, recipient, date, reasons);
            item.append(details, badges);
            historyList.appendChild(item);
        });

    } catch (error) {
        historyList.textContent = error.message;
    }
}


// ==========================================
// APPROVAL CENTER
// ==========================================

const approvalList = document.getElementById("approvalList");
const approvalStatus = document.getElementById("approvalStatus");
const refreshApprovalsButton = document.getElementById("refreshApprovals");
const approvalApiKeyInput = document.getElementById("approvalApiKey");
const unlockApprovalsButton = document.getElementById("unlockApprovals");
const approvalAuthStatus = document.getElementById("approvalAuthStatus");
const accountStatus = document.getElementById("accountStatus");
let approvalApiKey = "";

function csrfToken() {
    const item = document.cookie.split(";").map(v => v.trim()).find(v => v.startsWith("agentguard_csrf="));
    return item ? decodeURIComponent(item.split("=").slice(1).join("=")) : "";
}
function authHeaders(extra = {}) {
    return { "Content-Type": "application/json", "X-CSRF-Token": csrfToken(), ...extra };
}
async function authPost(path, body = {}) {
    const response = await fetch(path, { method: "POST", credentials: "same-origin", headers: authHeaders(), body: JSON.stringify(body) });
    const data = await response.json();
    if (!response.ok) { const detail = data.detail; const message = typeof detail === "string" ? detail : Array.isArray(detail) ? detail.map(item => item.msg || JSON.stringify(item)).join("; ") : detail && typeof detail === "object" ? JSON.stringify(detail) : "Request failed."; throw new Error(message); }
    return data;
}


// ==========================================
// AAE V1 — EIP-712 WALLET AUTHORIZATION
// This requests a typed-data signature only. It never broadcasts a chain tx.
// ==========================================
const aaeConnectButton = document.getElementById("ag-connect-wallet");
const aaeAuthorizeButton = document.getElementById("ag-wallet-authorize");
const aaeWalletAccount = document.getElementById("ag-wallet-account");
const aaeWalletStatus = document.getElementById("ag-wallet-auth-status");
const AAE_BNB_TESTNET_CHAIN_ID = 97;

function aaeSetStatus(message, state = "info") {
    if (!aaeWalletStatus) return;
    aaeWalletStatus.textContent = message;
    aaeWalletStatus.dataset.state = state;
}

function aaeShortAddress(address) {
    return address ? `${address.slice(0, 6)}…${address.slice(-4)}` : "No wallet connected";
}

function aaeExpandExponent(value) {
    const text = String(value).toLowerCase();
    if (!text.includes("e")) return text;
    const [mantissa, exponentText] = text.split("e");
    const exponent = Number(exponentText);
    const negative = mantissa.startsWith("-");
    const unsigned = negative ? mantissa.slice(1) : mantissa;
    const [whole, fraction = ""] = unsigned.split(".");
    const digits = whole + fraction;
    const point = whole.length + exponent;
    let expanded;
    if (point <= 0) expanded = "0." + "0".repeat(-point) + digits;
    else if (point >= digits.length) expanded = digits + "0".repeat(point - digits.length);
    else expanded = digits.slice(0, point) + "." + digits.slice(point);
    return (negative ? "-" : "") + expanded;
}

function aaeDecimalToWei(value) {
    const text = aaeExpandExponent(value).trim();
    if (!/^\d+(?:\.\d+)?$/.test(text)) throw new Error("Enter a valid positive BNB amount.");
    const [whole, fraction = ""] = text.split(".");
    if (fraction.length > 18) throw new Error("BNB amount cannot have more than 18 decimal places.");
    return BigInt(whole) * (10n ** 18n) + BigInt((fraction + "0".repeat(18)).slice(0, 18));
}

function aaeBuildTransaction(walletAddress) {
    if (!aaeLastAssessedTransaction) {
        throw new Error("Inspect this BNB transaction first. Wallet signing is only available for the latest successful assessment.");
    }
    const rawAmount = document.getElementById("amount").value.trim();
    const numericAmount = Number(rawAmount);
    if (!rawAmount || !Number.isFinite(numericAmount) || numericAmount <= 0) {
        throw new Error("Enter a valid positive BNB amount.");
    }
    // The existing risk engine uses JSON numbers. Ensure conversion to Number
    // has not changed the exact wei amount before any signature is requested.
    const enteredWei = aaeDecimalToWei(rawAmount);
    const serializedWei = aaeDecimalToWei(String(numericAmount));
    if (enteredWei !== serializedWei) {
        throw new Error("This amount loses precision in the current risk engine. Use a BNB amount with fewer decimal places.");
    }
    const recipient = document.getElementById("recipient_address").value.trim();
    if (!/^0x[0-9a-fA-F]{40}$/.test(recipient)) throw new Error("Enter a valid EVM recipient address.");
    const transactionId = document.getElementById("transaction_id").value.trim();
    if (!transactionId) throw new Error("Enter a transaction reference first.");
    const candidate = {
        transaction_id: transactionId,
        amount: numericAmount,
        network: "bnb",
        wallet_address: walletAddress,
        recipient_address: recipient,
        recipient_known: document.getElementById("recipient_known").checked,
        new_contract: document.getElementById("new_contract").checked,
        unlimited_approval: document.getElementById("unlimited_approval").checked,
        asset: "BNB",
        calldata: "0x"
    };
    const assessed = aaeLastAssessedTransaction;
    const fields = ["transaction_id", "amount", "network", "recipient_address", "recipient_known", "new_contract", "unlimited_approval", "asset", "calldata"];
    const changed = fields.some(field => candidate[field] !== assessed[field]);
    if (changed) {
        throw new Error("Transaction details changed after inspection. Run Evaluate Transaction again before requesting a wallet signature.");
    }
    if (candidate.unlimited_approval) {
        throw new Error("AAE v1 supports native BNB only; token approval authorization is not available in this release.");
    }
    return { ...assessed, wallet_address: walletAddress };
}

async function aaeWalletState() {
    if (!window.ethereum || typeof window.ethereum.request !== "function") {
        throw new Error("No browser wallet was detected. Install or open MetaMask or another EIP-1193 wallet.");
    }
    const accounts = await window.ethereum.request({ method: "eth_accounts" });
    const chainHex = await window.ethereum.request({ method: "eth_chainId" });
    if (!accounts || !accounts.length) throw new Error("Connect your wallet first.");
    const chainId = Number.parseInt(chainHex, 16);
    if (chainId !== AAE_BNB_TESTNET_CHAIN_ID) {
        throw new Error("Switch your wallet to BNB Smart Chain Testnet (chain ID 97), then reconnect.");
    }
    return { address: accounts[0], chainId };
}

if (aaeConnectButton) {
    aaeConnectButton.addEventListener("click", async () => {
        aaeConnectButton.disabled = true;
        try {
            if (!window.ethereum || typeof window.ethereum.request !== "function") {
                throw new Error("No browser wallet detected. Install or open MetaMask or another EVM wallet.");
            }
            const accounts = await window.ethereum.request({ method: "eth_requestAccounts" });
            const chainHex = await window.ethereum.request({ method: "eth_chainId" });
            const chainId = Number.parseInt(chainHex, 16);
            if (!accounts || !accounts.length) throw new Error("Wallet connection was not granted.");
            if (chainId !== AAE_BNB_TESTNET_CHAIN_ID) {
                aaeConnectedWallet = "";
                aaeAuthorizeButton.disabled = true;
                throw new Error("Your wallet is on chain " + chainId + ". Switch to BNB Smart Chain Testnet (97) and connect again.");
            }
            aaeConnectedWallet = accounts[0];
            aaeWalletAccount.textContent = aaeShortAddress(aaeConnectedWallet) + " · BNB Testnet";
            aaeAuthorizeButton.disabled = false;
            aaeSetStatus("Wallet connected. Review the transaction details, then request a signature.", "success");
        } catch (error) {
            aaeSetStatus(error.message, "error");
        } finally {
            aaeConnectButton.disabled = false;
        }
    });
}

if (window.ethereum && typeof window.ethereum.on === "function") {
    window.ethereum.on("accountsChanged", (accounts) => {
        aaeConnectedWallet = accounts && accounts.length ? accounts[0] : "";
        if (aaeWalletAccount) aaeWalletAccount.textContent = aaeConnectedWallet ? aaeShortAddress(aaeConnectedWallet) : "No wallet connected";
        if (aaeAuthorizeButton) aaeAuthorizeButton.disabled = !aaeConnectedWallet;
        aaeSetStatus(aaeConnectedWallet ? "Wallet account changed. Review the new account before signing." : "Wallet disconnected.", "warning");
    });
    window.ethereum.on("chainChanged", (chainHex) => {
        const chainId = Number.parseInt(chainHex, 16);
        if (chainId !== AAE_BNB_TESTNET_CHAIN_ID) {
            aaeConnectedWallet = "";
            if (aaeAuthorizeButton) aaeAuthorizeButton.disabled = true;
            if (aaeWalletAccount) aaeWalletAccount.textContent = "Wrong network";
            aaeSetStatus("Switch back to BNB Smart Chain Testnet (chain ID 97).", "error");
        }
    });
}

if (aaeAuthorizeButton) {
    aaeAuthorizeButton.addEventListener("click", async () => {
        aaeAuthorizeButton.disabled = true;
        aaeConnectButton.disabled = true;
        try {
            if (document.getElementById("network").value !== "bnb") {
                throw new Error("Select BNB Chain in the transaction form before wallet authorization.");
            }
            const initialWallet = await aaeWalletState();
            if (!aaeConnectedWallet || initialWallet.address.toLowerCase() !== aaeConnectedWallet.toLowerCase()) {
                throw new Error("The connected wallet changed. Reconnect before continuing.");
            }
            const transaction = aaeBuildTransaction(initialWallet.address);
            aaeSetStatus("Step 1 of 5: running the transaction risk assessment…");

            const assessmentResponse = await fetch("/intelligence", {
                method: "POST", credentials: "same-origin",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(transaction)
            });
            const assessment = await assessmentResponse.json();
            if (!assessmentResponse.ok) throw new Error(assessment.detail || "Security assessment failed.");
            displayResults(assessment);
            const decision = assessment.security_report?.decision;
            if (decision === "BLOCK") {
                const reasons = assessment.security_report?.reasons || [];
                throw new Error("AgentGuardAI blocked this transaction: " + (reasons.join("; ") || "security checks did not pass."));
            }
            if (!decision) throw new Error("The security engine did not return a valid decision.");

            let approvalId = null;
            if (decision === "REQUIRE_CONFIRMATION") {
                if (!approvalApiKey) {
                    throw new Error("This transaction requires personal approval. Unlock the Approval Center with your Personal Approval Key, then try again.");
                }
                aaeSetStatus("Step 2 of 5: creating the required personal approval…");
                const approvalData = await authPost("/approvals", transaction);
                if (!approvalData.approval_required || !approvalData.approval?.approval_id) {
                    throw new Error("The approval service did not create the required approval record.");
                }
                approvalId = approvalData.approval.approval_id;
                const approveResponse = await fetch("/approvals/" + encodeURIComponent(approvalId) + "/approve", {
                    method: "POST", credentials: "same-origin",
                    headers: authHeaders({ "X-Approval-Key": approvalApiKey }),
                    body: JSON.stringify(transaction)
                });
                const approveData = await approveResponse.json();
                if (!approveResponse.ok) throw new Error(approveData.detail || "Personal approval failed.");
                if (approveData.status !== "APPROVED" && approveData.approved !== true) {
                    // The approval endpoint's response shape may expose an alternate
                    // success flag; do not proceed unless it explicitly confirms.
                    if (approveData.success !== true) throw new Error("Approval was not confirmed by the server.");
                }
            }

            aaeSetStatus("Step 3 of 5: requesting a short-lived EIP-712 intent…");
            const issued = await authPost("/authorization/nonce", {
                transaction, wallet_address: initialWallet.address, chain_id: AAE_BNB_TESTNET_CHAIN_ID
            });
            if (!issued.authorization || !issued.nonce || !issued.expires_at) {
                throw new Error("Authorization service returned an incomplete signing request.");
            }

            const beforeSign = await aaeWalletState();
            if (beforeSign.address.toLowerCase() !== initialWallet.address.toLowerCase()) {
                throw new Error("Wallet account changed before signing. Start again with the intended wallet.");
            }
            aaeSetStatus("Step 4 of 5: review the EIP-712 message in your wallet. No transaction is being sent.");
            const signature = await window.ethereum.request({
                method: "eth_signTypedData_v4",
                params: [initialWallet.address, JSON.stringify(issued.authorization)]
            });
            if (typeof signature !== "string" || !/^0x[0-9a-fA-F]{130}$/.test(signature)) {
                throw new Error("Wallet returned an invalid signature format.");
            }
            const afterSign = await aaeWalletState();
            if (afterSign.address.toLowerCase() !== initialWallet.address.toLowerCase()) {
                throw new Error("Wallet account changed after signing. The authorization will not be submitted.");
            }

            aaeSetStatus("Step 5 of 5: verifying the wallet signature and running the protected simulation…");
            const processPayload = {
                ...transaction,
                wallet_authorization: {
                    nonce: issued.nonce,
                    expires_at: issued.expires_at,
                    signature,
                    chain_id: AAE_BNB_TESTNET_CHAIN_ID
                }
            };
            if (approvalId) processPayload.approval_id = approvalId;
            const processResponse = await fetch("/process", {
                method: "POST", credentials: "same-origin",
                headers: authHeaders(), body: JSON.stringify(processPayload)
            });
            const processData = await processResponse.json();
            if (!processResponse.ok) throw new Error(processData.detail || "Wallet authorization or simulation failed.");
            const status = processData.execution_result?.status || "UNKNOWN";
            aaeSetStatus("Wallet signature verified. AgentGuardAI simulation result: " + status + ". No blockchain transaction was broadcast.", status === "EXECUTED" ? "success" : "warning");
            const executionNode = document.getElementById("execution-status");
            if (executionNode) executionNode.textContent = "SIMULATED ONLY: " + status;
            if (typeof loadTransactionHistory === "function") {
                // History is private; the endpoint returns 401 until the user logs in.
                await loadTransactionHistory();
            }
        } catch (error) {
            aaeSetStatus(error.message || "Wallet authorization failed.", "error");
        } finally {
            aaeAuthorizeButton.disabled = !aaeConnectedWallet;
            aaeConnectButton.disabled = false;
        }
    });
}
function showOneTimeKey(data) {
    approvalApiKey = data.approval_key;
    approvalApiKeyInput.value = data.approval_key;
    approvalAuthStatus.textContent = data.warning + " Store it safely; it will not be shown again.";
}
document.getElementById("registerAccount").addEventListener("click", async () => {
    try { const data = await authPost("/auth/register", { email: document.getElementById("accountEmail").value, password: document.getElementById("accountPassword").value }); accountStatus.textContent = data.message; window.agentGuardAccountWizard?.completeStep(0); }
    catch (e) { accountStatus.textContent = e.message; }
});
document.getElementById("verifyEmailAccount").addEventListener("click", async () => {
    try { const data = await authPost("/auth/verify-email", { token: document.getElementById("emailVerificationToken").value }); accountStatus.textContent = data.message; window.agentGuardAccountWizard?.completeStep(1); }
    catch (e) { accountStatus.textContent = e.message; }
});
document.getElementById("loginAccount").addEventListener("click", async () => {
    try { const data = await authPost("/auth/login", { email: document.getElementById("accountEmail").value, password: document.getElementById("accountPassword").value }); accountStatus.textContent = "Logged in as " + data.user.email; window.agentGuardAccountWizard?.completeStep(0); window.agentGuardAccountWizard?.completeStep(1); await window.agentGuardDeveloperPlatform.loadDeveloperApiKeys(); await window.agentGuardDeveloperPlatform.loadDeveloperAnalytics(); }
    catch (e) { accountStatus.textContent = e.message; }
});
document.getElementById("logoutAccount").addEventListener("click", async () => {
    try { const data = await authPost("/auth/logout"); approvalApiKey = ""; approvalApiKeyInput.value = ""; approvalList.textContent = "Log in to view approvals."; window.agentGuardDeveloperPlatform.clearDeveloperApiKeys(); window.agentGuardDeveloperPlatform.clearDeveloperAnalytics(); accountStatus.textContent = data.message; }
    catch (e) { accountStatus.textContent = e.message; }
});
document.getElementById("createApprovalKey").addEventListener("click", async () => {
    try { const data = await authPost("/auth/approval-key"); showOneTimeKey(data); if (data && data.approval_key) window.agentGuardAccountWizard?.completeStep(2); }
    catch (e) { approvalAuthStatus.textContent = e.message; }
});
document.getElementById("requestKeyRecovery").addEventListener("click", async () => {
    try { const data = await authPost("/auth/approval-key/recovery", { email: document.getElementById("accountEmail").value }); accountStatus.textContent = data.message; }
    catch (e) { accountStatus.textContent = e.message; }
});
document.getElementById("completeKeyRecovery").addEventListener("click", async () => {
    try { const data = await authPost("/auth/approval-key/recover", { token: document.getElementById("recoveryToken").value }); showOneTimeKey(data); if (data && data.approval_key) window.agentGuardAccountWizard?.completeStep(2); accountStatus.textContent = "Approval Key replaced. Please log in again."; }
    catch (e) { accountStatus.textContent = e.message; }
});
function formatTimestamp(value) {
    if (!value) return "Date unavailable";
    const numeric = Number(value);
    const date = Number.isFinite(numeric) ? new Date(numeric < 1000000000000 ? numeric * 1000 : numeric) : new Date(value);
    return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString();
}
async function loadApprovals() {
    if (!approvalApiKey) { approvalList.textContent = "Log in and unlock the Approval Center with your personal key."; return; }
    approvalList.textContent = "Loading approvals...";
    try {
        const query = new URLSearchParams({ limit: "50" });
        if (approvalStatus.value) query.set("status", approvalStatus.value);
        const response = await fetch("/approvals?" + query.toString(), { credentials: "same-origin", headers: { "X-Approval-Key": approvalApiKey } });
        const data = await response.json();
        if (!response.ok) throw new Error(data.detail || "Could not load approvals.");
        approvalList.replaceChildren();
        if (!data.approvals?.length) { approvalList.textContent = "No approvals found."; return; }
        data.approvals.forEach(approval => {
            const item = document.createElement("div"); item.className = "record-item";
            const details = document.createElement("div"); details.className = "record-details";
            const title = document.createElement("h3"); title.textContent = "Transaction: " + approval.transaction_id;
            const id = document.createElement("p"); id.textContent = "Approval ID: " + approval.approval_id;
            const created = document.createElement("p"); created.textContent = "Created: " + formatTimestamp(approval.created_at);
            const badge = document.createElement("span"); const status = String(approval.status || "UNKNOWN").toLowerCase(); badge.className = "status-badge " + status; badge.textContent = status.toUpperCase();
            details.append(title, id, created); item.append(details, badge); approvalList.appendChild(item);
        });
    } catch (error) { approvalList.textContent = error.message; }
}
async function unlockApprovalCenter() {
    approvalApiKey = approvalApiKeyInput.value.trim();
    if (!approvalApiKey) { approvalAuthStatus.textContent = "Enter your personal Approval Key."; return; }
    try { const response = await fetch("/approvals?limit=1", { credentials: "same-origin", headers: { "X-Approval-Key": approvalApiKey } }); const data = await response.json(); if (!response.ok) throw new Error(data.detail || "Authorization failed."); approvalAuthStatus.textContent = "Approval Center unlocked for your account."; await loadApprovals(); }
    catch (error) { approvalApiKey = ""; approvalAuthStatus.textContent = error.message; }
}
// DASHBOARD EVENT LISTENERS
// ==========================================

if (refreshHistoryButton) refreshHistoryButton.addEventListener("click", loadTransactionHistory);

if (refreshApprovalsButton) refreshApprovalsButton.addEventListener("click", loadApprovals);

if (approvalStatus) approvalStatus.addEventListener("change", loadApprovals);

if (unlockApprovalsButton) unlockApprovalsButton.addEventListener("click", unlockApprovalCenter);

approvalApiKeyInput.addEventListener("keydown", function (event) {
    if (event.key === "Enter") {
        unlockApprovalCenter();
    }
});


// Load dashboard records when the page opens.

loadTransactionHistory();

// ==========================================
// AGENTGUARD CAROUSEL AND NETWORK THEME CONTROLS
// ==========================================

const networkSelector = document.getElementById("network");
const activityTrack = document.getElementById("activityTrack");
const activityPrev = document.getElementById("activityPrev");
const activityNext = document.getElementById("activityNext");
// AGENTGUARD CONTINUOUS INFINITE CAROUSEL
const carouselViewport = activityTrack?.parentElement;



const originalCards = activityTrack
    ? Array.from(activityTrack.children)
    : [];

const originalCardCount = originalCards.length;
const carouselDuration = 60000;

if (activityTrack && carouselViewport && originalCardCount > 0) {
    originalCards.forEach(card => {
        const clone = card.cloneNode(true);
        clone.setAttribute("aria-hidden", "true");
        clone.querySelectorAll("[id]").forEach(el => el.removeAttribute("id"));
        activityTrack.appendChild(clone);
    });

    activityTrack.style.animation =
        `agentGuardContinuousSlide ${carouselDuration}ms linear infinite`;
}

function moveCarousel(direction) {
    if (!activityTrack || originalCardCount === 0) return;

    const animation = activityTrack.getAnimations()[0];

    if (animation) {
        const stepDuration = carouselDuration / originalCardCount;
        animation.currentTime =
            (Number(animation.currentTime) || 0) + direction * stepDuration;
    }
}

if (carouselViewport && activityTrack) {
    carouselViewport.addEventListener("mouseenter", () => {
        activityTrack.style.animationPlayState = "paused";
    });

    carouselViewport.addEventListener("mouseleave", () => {
        activityTrack.style.animationPlayState = "running";
    });

    carouselViewport.addEventListener("focusin", () => {
        activityTrack.style.animationPlayState = "paused";
    });

    carouselViewport.addEventListener("focusout", () => {
        activityTrack.style.animationPlayState = "running";
    });
}

// Carousel navigation buttons
if (activityPrev) {
    activityPrev.addEventListener("click", () => moveCarousel(-1));
}

if (activityNext) {
    activityNext.addEventListener("click", () => moveCarousel(1));
}





// AGENTGUARD MOBILE NAVIGATION — robust delegated controls
(() => {
    const toggle = document.getElementById("mobileMenuToggle");
    const sidebar = document.getElementById("mainSidebar");
    const backdrop = document.getElementById("sidebarBackdrop");
    if (!toggle || !sidebar) return;

    const isMobile = () => window.matchMedia("(max-width: 900px)").matches;
    const setOpen = (open) => {
        document.body.classList.toggle("nav-open", Boolean(open) && isMobile());
        const expanded = document.body.classList.contains("nav-open");
        toggle.setAttribute("aria-expanded", String(expanded));
        toggle.setAttribute("aria-label", expanded ? "Close navigation menu" : "Open navigation menu");
        if (backdrop) backdrop.setAttribute("aria-hidden", String(!expanded));
    };

    toggle.addEventListener("click", (event) => {
        event.preventDefault();
        setOpen(!document.body.classList.contains("nav-open"));
    });
    backdrop?.addEventListener("click", () => setOpen(false));

    // Delegation also covers links inside expandable navigation groups.
    sidebar.addEventListener("click", (event) => {
        const link = event.target.closest("a[href^='#']");
        if (!link) return;
        const targetId = decodeURIComponent(link.getAttribute("href").slice(1));
        const target = document.getElementById(targetId);
        if (!target) return;
        sidebar.querySelectorAll("nav a.active").forEach(item => item.classList.remove("active"));
        link.classList.add("active");
        const group = link.closest("details.nav-group");
        if (group) group.open = true;
        setOpen(false);
        // Native hash navigation remains enabled; this just closes the drawer.
    });

    document.addEventListener("keydown", event => {
        if (event.key === "Escape") setOpen(false);
    });
    window.addEventListener("resize", () => { if (!isMobile()) setOpen(false); });
    window.addEventListener("hashchange", () => {
        const hash = window.location.hash || "#dashboard";
        sidebar.querySelectorAll("nav a").forEach(link => {
            link.classList.toggle("active", link.getAttribute("href") === hash);
            if (link.classList.contains("active")) {
                const group = link.closest("details.nav-group");
                if (group) group.open = true;
            }
        });
    });
})();

// (Escape and resize handling for the mobile menu lives in the sidebar module above.)

// AGENTGUARD NETWORK THEME SWITCHER
// Every accent colour in styles.css follows body[data-network]; the choice is remembered per browser.
const NETWORK_THEME_KEY = "agentguard_network_theme";

function updateNetworkTheme() {
    if (!networkSelector) return;

    document.body.dataset.network = networkSelector.value;
    try { localStorage.setItem(NETWORK_THEME_KEY, networkSelector.value); } catch (error) { /* storage unavailable */ }
}

// Restore the last network on page load, then apply its theme
if (networkSelector) {
    try {
        const saved = localStorage.getItem(NETWORK_THEME_KEY);
        if (saved && [...networkSelector.options].some((option) => option.value === saved)) {
            networkSelector.value = saved;
            networkSelector.dispatchEvent(new Event("change"));
        }
    } catch (error) { /* storage unavailable */ }
}
updateNetworkTheme();

// Update the theme whenever the network changes
if (networkSelector) {
    networkSelector.addEventListener("change", updateNetworkTheme);
}

// Keep duplicated NEAR market carousel cards synchronised with live data.
function syncNearMarketCarouselClones() {
    const track = document.getElementById("nearMarketTrack");
    if (!track) return;

    const cards = Array.from(track.children);
    const originals = cards.filter(
        card => card.getAttribute("aria-hidden") !== "true"
    );
    const clones = cards.filter(
        card => card.getAttribute("aria-hidden") === "true"
    );

    originals.forEach((original, index) => {
        const clone = clones[index];
        if (!clone) return;

        clone.innerHTML = original.innerHTML;
        clone.removeAttribute("id");
        clone.setAttribute("aria-hidden", "true");

        clone.querySelectorAll("[id]").forEach(element => {
            element.removeAttribute("id");
        });
    });
}
// AGENTGUARD NEAR MARKET AND VOLUME MONITOR
async function loadNearMarket() {
    const priceElement = document.getElementById("near-price");
    const changeElement = document.getElementById("near-price-change");
    const updatedElement = document.getElementById("near-price-updated");
    const volumeElement = document.getElementById("near-volume");
    const volumeChangeElement = document.getElementById("near-volume-change");
    const volumeUpdatedElement = document.getElementById("near-volume-updated");

    if (!priceElement || !changeElement || !updatedElement) return;

    try {
        const response = await fetch("/near/market");
        const result = await response.json();

        if (!response.ok || !result.success) {
            throw new Error(result.detail || "Market data unavailable");
        }

        const market = result.data;
        const price = Number(market.price);
        const change = Number(market.price_change_24h_percent);
        const volume = Number(market.volume_24h);

        if (
            !Number.isFinite(price) ||
            !Number.isFinite(change) ||
            !Number.isFinite(volume) ||
            volume < 0
        ) {
            throw new Error("Invalid market data received");
        }

        priceElement.textContent = "$" + price.toLocaleString(
            "en-US",
            { minimumFractionDigits: 2, maximumFractionDigits: 6 }
        );

        const direction = change >= 0 ? "+" : "";

        changeElement.textContent =
            "24h change: " + direction + change.toFixed(2) + "%";

        changeElement.dataset.direction =
            change >= 0 ? "up" : "down";

        if (market.last_updated) {
            const updated = new Date(market.last_updated);

            updatedElement.textContent = Number.isNaN(updated.getTime())
                ? "Source: CoinGecko"
                : "Updated: " + updated.toLocaleTimeString();
        } else {
            updatedElement.textContent = "Source: CoinGecko";
        }

        if (volumeElement && volumeChangeElement && volumeUpdatedElement) {
            volumeElement.textContent = "$" + volume.toLocaleString(
                "en-US",
                { maximumFractionDigits: 0 }
            );

            const storageKey = "agentguard_near_volume_previous";
            const currentTime = Date.now();
            let previous = null;

            try {
                previous = JSON.parse(localStorage.getItem(storageKey));
            } catch {
                previous = null;
            }

            if (
                previous &&
                Number.isFinite(Number(previous.volume)) &&
                Number(previous.volume) > 0 &&
                Number.isFinite(Number(previous.timestamp)) &&
                currentTime > Number(previous.timestamp)
            ) {
                const previousVolume = Number(previous.volume);
                const percentageChange =
                    ((volume - previousVolume) / previousVolume) * 100;

                const sign = percentageChange >= 0 ? "+" : "";

                volumeChangeElement.textContent =
                    "Since previous check: " +
                    sign + percentageChange.toFixed(2) + "%";

                volumeChangeElement.dataset.direction =
                    percentageChange >= 0 ? "up" : "down";

                const minutes = Math.max(
                    1,
                    Math.round(
                        (currentTime - Number(previous.timestamp)) / 60000
                    )
                );

                volumeUpdatedElement.textContent =
                    "Compared with " + minutes + " minute(s) ago";
            } else {
                volumeChangeElement.textContent =
                    "Baseline saved; comparison starts next check";

                volumeUpdatedElement.textContent =
                    "Current rolling 24h volume | CoinGecko";
            }

            try {
                localStorage.setItem(storageKey, JSON.stringify({
                    volume: volume,
                    timestamp: currentTime
                }));
            } catch (storageError) {
                console.warn("Could not save previous volume:", storageError);
            }
        }

        syncNearMarketCarouselClones();

    } catch (error) {
        priceElement.textContent = "Unavailable";
        changeElement.textContent = "Market data unavailable";
        updatedElement.textContent = "Please try again later";

        if (volumeElement) volumeElement.textContent = "Unavailable";
        if (volumeChangeElement) {
            volumeChangeElement.textContent = "Volume data unavailable";
        }
        if (volumeUpdatedElement) {
            volumeUpdatedElement.textContent = "Please try again later";
        }

        syncNearMarketCarouselClones();
        console.error("NEAR market error:", error);
    }
}

loadNearMarket();

// Refresh market data every five minutes while the page is visible.
setInterval(() => {
    if (!document.hidden) {
        loadNearMarket();
    }
}, 5 * 60 * 1000);


// AGENTGUARD NEAR LARGE BUY MONITOR
function formatNearTransactionAge(timestamp) {
    if (!timestamp) return "Transaction time unavailable";

    let transactionDate;

    if (typeof timestamp === "number") {
        transactionDate = new Date(
            timestamp < 100000000000 ? timestamp * 1000 : timestamp
        );
    } else {
        transactionDate = new Date(timestamp);
    }

    if (Number.isNaN(transactionDate.getTime())) {
        return "Transaction time unavailable";
    }

    const ageSeconds = Math.max(
        0,
        Math.floor((Date.now() - transactionDate.getTime()) / 1000)
    );

    if (ageSeconds < 60) return ageSeconds + " seconds ago";

    const minutes = Math.floor(ageSeconds / 60);
    if (minutes < 60) return minutes + " minutes ago";

    const hours = Math.floor(minutes / 60);
    if (hours < 24) return hours + " hours ago";

    const days = Math.floor(hours / 24);
    return days + " days ago";
}

async function loadNearLargeBuys() {
    const countElement = document.getElementById("near-large-buy-count");
    const listElement = document.getElementById("near-large-buy-list");

    if (!countElement || !listElement) return;

    let statusElement = document.getElementById("near-large-buy-status");

    if (!statusElement) {
        statusElement = document.createElement("small");
        statusElement.id = "near-large-buy-status";
        statusElement.className = "near-large-buy-status";
        listElement.parentElement.insertBefore(statusElement, listElement);
    }

    try {
        const response = await fetch("/near/large-buys");

        if (!response.ok) {
            throw new Error("Large-buy API unavailable");
        }

        const result = await response.json();

        if (!result.success || !Array.isArray(result.data)) {
            throw new Error("Invalid large-buy response");
        }

        const updatedDate = result.last_updated
            ? new Date(result.last_updated)
            : null;

        const updatedText =
            updatedDate && !Number.isNaN(updatedDate.getTime())
                ? updatedDate.toLocaleString()
                : "Unavailable";

        statusElement.textContent =
            (result.is_stale ? "STALE DATA" : "FRESH DATA") +
            " | Last updated: " + updatedText;

        statusElement.dataset.status =
            result.is_stale ? "stale" : "fresh";

        listElement.replaceChildren();

        if (result.data.length === 0) {
            countElement.textContent = "No buy detected";

            const message = document.createElement("p");
            message.textContent =
                "No verified NEAR purchases found in the latest feed.";

            listElement.appendChild(message);
            syncNearMarketCarouselClones();
            return;
        }

        const buy = result.data[0];

        countElement.textContent = "Largest buy";

        const item = document.createElement("div");
        item.className = "near-large-buy-item";

        const value = document.createElement("p");
        value.textContent =
            "$" + Number(buy.usd_value).toLocaleString("en-US", {
                maximumFractionDigits: 2
            }) + " | " +
            Number(buy.near_amount).toLocaleString("en-US", {
                maximumFractionDigits: 4
            }) + " NEAR";

        const wallet = document.createElement("small");
        wallet.textContent = "Wallet: " + (buy.wallet || "Unknown");

        const age = document.createElement("small");
        age.className = "near-transaction-age";
        age.textContent =
            "Transaction age: " +
            formatNearTransactionAge(buy.timestamp);

        const link = document.createElement("a");
        link.textContent = "View transaction";
        link.href = buy.transaction_url ||
            "https://nearblocks.io/txns/" +
            encodeURIComponent(buy.transaction_hash);
        link.target = "_blank";
        link.rel = "noopener noreferrer";

        item.append(value, wallet, age, link);
        listElement.appendChild(item);
        syncNearMarketCarouselClones();

    } catch (error) {
        console.error("NEAR large-buy error:", error);

        if (statusElement.textContent) {
            statusElement.textContent += " | Refresh failed";
        }

        syncNearMarketCarouselClones();
    }
}
loadNearLargeBuys();

// Refresh large-buy data every 60 seconds.
setInterval(() => {
    if (!document.hidden) {
        loadNearLargeBuys();
    }
}, 60 * 1000);


// AGENTGUARD LIVE NEAR NETWORK ACTIVITY MONITOR
let nearNetworkRequestRunning = false;
let nearNetworkHasSuccessfulData = false;

async function loadNearNetworkActivity() {
    if (nearNetworkRequestRunning || document.hidden) return;

    const status = document.getElementById("near-network-status");
    const statusDot = document.getElementById("near-network-status-dot");

    if (!status || !statusDot) return;

    nearNetworkRequestRunning = true;

    if (!nearNetworkHasSuccessfulData) {
        status.textContent = "Connecting...";
    }

    try {
        const response = await fetch("/near/network-activity?network=mainnet", {
            cache: "no-store"
        });

        if (!response.ok) {
            throw new Error("NEAR network activity API returned " + response.status);
        }

        const result = await response.json();

        if (!result.success || !result.data) {
            throw new Error("Invalid NEAR network activity response");
        }

        const block = result.data;

        const requiredFields = [
            "block_height",
            "block_hash",
            "block_producer",
            "block_timestamp",
            "shard_chunk_count",
            "included_chunk_count"
        ];

        for (const field of requiredFields) {
            if (block[field] === undefined || block[field] === null) {
                throw new Error("Missing network activity field: " + field);
            }
        }

        const setText = (id, value) => {
            const element = document.getElementById(id);
            if (element) element.textContent = value;
        };

        setText("near-block-height", Number(block.block_height).toLocaleString());
        setText("near-block-producer", block.block_producer);
        setText("near-shard-count", Number(block.shard_chunk_count).toLocaleString());
        setText("near-included-count", Number(block.included_chunk_count).toLocaleString());

        const hash = String(block.block_hash);
        setText("near-block-hash", hash);
        const hashElement = document.getElementById("near-block-hash");
        if (hashElement) hashElement.title = hash;

        const blockDate = new Date(block.block_timestamp);
        if (Number.isNaN(blockDate.getTime())) {
            throw new Error("Invalid block timestamp");
        }

        setText("near-block-time", blockDate.toLocaleString("en-GB", {
            timeZone: "UTC",
            dateStyle: "medium",
            timeStyle: "medium"
        }) + " UTC");

        setText("near-network-updated", new Date().toLocaleTimeString());

        status.textContent = "Live | Finalized";
        statusDot.classList.remove("is-error");
        statusDot.classList.add("is-live");

        nearNetworkHasSuccessfulData = true;

    } catch (error) {
        console.error("NEAR network activity error:", error);

        status.textContent = nearNetworkHasSuccessfulData
            ? "Connection issue | Showing last data"
            : "Network data unavailable";

        statusDot.classList.remove("is-live");
        statusDot.classList.add("is-error");

    } finally {
        nearNetworkRequestRunning = false;
    }
}

loadNearNetworkActivity();

// Refresh finalized block information every 60 seconds.
setInterval(() => {
    if (!document.hidden) {
        loadNearNetworkActivity();
    }
}, 60 * 1000);

// AGENTGUARD BACKEND HEALTH MONITOR

async function checkSystemHealth() {
    const status = document.getElementById("systemStatus");
    const statusText = document.getElementById("systemStatusText");
    const statusDot = document.getElementById("systemStatusDot");

    const sidebarText = document.getElementById("sidebarEngineStatusText");
    const sidebarDot = document.getElementById("sidebarEngineStatusDot");

    if (!status || !statusText || !statusDot ||
        !sidebarText || !sidebarDot) {
        return;
    }

    try {
        const response = await fetch("/health", {
            method: "GET",
            cache: "no-store"
        });

        const data = await response.json();

        if (!response.ok || data.status !== "healthy") {
            throw new Error("Backend health check failed.");
        }

        statusText.textContent = "System Online";
        sidebarText.textContent = "Backend Online";

        status.classList.remove("status-offline", "status-checking");
        status.classList.add("status-online");

        [statusDot, sidebarDot].forEach(dot => {
            dot.classList.remove("status-offline", "status-checking");
            dot.classList.add("status-online");
        });

    } catch (error) {
        statusText.textContent = "System Offline";
        sidebarText.textContent = "Backend Unavailable";

        status.classList.remove("status-online", "status-checking");
        status.classList.add("status-offline");

        [statusDot, sidebarDot].forEach(dot => {
            dot.classList.remove("status-online", "status-checking");
            dot.classList.add("status-offline");
        });

        console.error("Backend health check:", error);
    }
}

checkSystemHealth();

setInterval(() => {
    if (!document.hidden) {
        checkSystemHealth();
    }
}, 60 * 1000);

// AGENTGUARD FIVE-IMAGE FEATURE-MATCHED ROTATION
(function () {
    const imageSets = {
        "Wallet Risk Signals": [
            "/static/images/wallet-guard.svg",
            "/static/images/wallet-risk.webp",
            "/static/images/wallet-feature-1.svg",
            "/static/images/wallet-feature-2.svg",
            "/static/images/wallet-feature-3.svg"
        ],
        "Transaction Security": [
            "/static/images/transaction-flow.svg",
            "/static/images/transaction-security.webp",
            "/static/images/transaction-feature-1.svg",
            "/static/images/transaction-feature-2.svg",
            "/static/images/transaction-feature-3.svg"
        ],
        "Contract Risk Checks": [
            "/static/images/contract-shield.svg",
            "/static/images/contract-risk.webp",
            "/static/images/contract-feature-1.svg",
            "/static/images/contract-feature-2.svg",
            "/static/images/contract-feature-3.svg"
        ],
        "Risk Intelligence": [
            "/static/images/risk-intelligence.svg",
            "/static/images/risk-intelligence.webp",
            "/static/images/intelligence-feature-1.svg",
            "/static/images/intelligence-feature-2.svg",
            "/static/images/intelligence-feature-3.svg"
        ],
        "Approval Tracking": [
            "/static/images/approval-security.svg",
            "/static/images/approval-tracking.webp",
            "/static/images/approval-feature-1.svg",
            "/static/images/approval-feature-2.svg",
            "/static/images/approval-feature-3.svg"
        ],
        "Network Risk Assessment": [
            "/static/images/network-intelligence.svg",
            "/static/images/network-risk.webp",
            "/static/images/network-feature-1.svg",
            "/static/images/network-feature-2.svg",
            "/static/images/network-feature-3.svg"
        ],
        "NEAR Market Price": [
            "/static/images/near-market-visual.svg",
            "/static/images/near-market.webp",
            "/static/images/price-feature-1.svg",
            "/static/images/price-feature-2.svg",
            "/static/images/price-feature-3.svg"
        ],
        "NEAR Trading Volume": [
            "/static/images/near-volume-visual.svg",
            "/static/images/near-volume-activity.svg",
            "/static/images/volume-feature-1.svg",
            "/static/images/volume-feature-2.svg",
            "/static/images/volume-feature-3.svg"
        ],
        "Largest NEAR Pool Buy": [
            "/static/images/near-large-buy-visual.svg",
            "/static/images/near-large-buy.webp",
            "/static/images/largebuy-feature-1.svg",
            "/static/images/largebuy-feature-2.svg",
            "/static/images/largebuy-feature-3.svg"
        ]
    };

    const IMAGE_INTERVAL = 12000;
    const FADE_DURATION = 700;

    function applyAIImages() {
        document.querySelectorAll(".activity-card").forEach(card => {
            if (card.dataset.imageRotationReady === "true") return;

            const title = card.querySelector("h3")?.textContent.trim();
            const images = imageSets[title];
            const visual = card.querySelector(".activity-visual");

            if (!images || !visual) return;

            let img = visual.querySelector(".ai-card-image");

            if (!img) {
                img = document.createElement("img");
                img.className = "ai-card-image";
                img.alt = title + " feature illustration";
                img.loading = "lazy";
                visual.prepend(img);
            }

            card.dataset.imageRotationReady = "true";

            let index = 0;
            img.src = images[index];

            images.forEach(src => {
                const preload = new Image();
                preload.src = src;
            });

            window.setInterval(() => {
                if (document.hidden || !img.isConnected) return;

                const nextIndex = (index + 1) % images.length;
                const nextImage = new Image();

                nextImage.onload = () => {
                    img.classList.add("is-changing");

                    window.setTimeout(() => {
                        if (!img.isConnected) return;

                        img.src = nextImage.src;
                        index = nextIndex;

                        requestAnimationFrame(() => {
                            img.classList.remove("is-changing");
                        });
                    }, FADE_DURATION);
                };

                nextImage.src = images[nextIndex];
            }, IMAGE_INTERVAL);
        });
    }

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", applyAIImages);
    } else {
        applyAIImages();
    }
})();
// AGENTGUARD NEAR ACCESS-KEY SECURITY SCANNER
// ==========================================

(() => {
    const form = document.getElementById("access-key-form");
    if (!form) return;

    const accountInput = document.getElementById("access-key-account");
    const networkInput = document.getElementById("access-key-network");
    const scanButton = document.getElementById("access-key-scan-button");
    const message = document.getElementById("access-key-message");
    const results = document.getElementById("access-key-results");
    const status = document.getElementById("access-key-status");
    const statusDot = document.getElementById("access-key-status-dot");
    const tableBody = document.getElementById("access-key-table-body");

    tableBody.addEventListener("click", async (event) => {
        const copyButton = event.target.closest(".copy-public-key-button");

        if (!copyButton || !tableBody.contains(copyButton)) return;

        const publicKey = copyButton.dataset.publicKey;
        if (!publicKey) return;

        const originalText = copyButton.textContent;
        let copied = false;

        try {
            if (navigator.clipboard && window.isSecureContext) {
                await navigator.clipboard.writeText(publicKey);
                copied = true;
            } else {
                const temporaryInput = document.createElement("textarea");
                temporaryInput.value = publicKey;
                temporaryInput.style.position = "fixed";
                temporaryInput.style.opacity = "0";
                document.body.appendChild(temporaryInput);
                temporaryInput.select();
                copied = document.execCommand("copy");
                temporaryInput.remove();
            }
        } catch (error) {
            console.warn("Public key copy failed:", error);
        }

        copyButton.textContent = copied ? "Copied" : "Copy failed";

        setTimeout(() => {
            copyButton.textContent = originalText;
        }, 1600);
    });

    let scanRunning = false;

    function setText(id, value) {
        const element = document.getElementById(id);
        if (element) element.textContent = String(value);
    }

    function escapeHTML(value) {
        return String(value ?? "").replace(/[&<>"']/g, character => ({
            "&": "&amp;",
            "<": "&lt;",
            ">": "&gt;",
            '"': "&quot;",
            "'": "&#39;"
        })[character]);
    }

    function setStatus(label, state) {
        status.textContent = label;
        statusDot.classList.remove("is-live", "is-error");
        if (state) statusDot.classList.add(state);
    }

    function formatNumber(value) {
        const number = Number(value);
        return Number.isFinite(number) ? number.toLocaleString() : "--";
    }

    function renderKeys(keys) {
        const riskPriority = { HIGH: 0, MEDIUM: 1, LOW: 2, UNKNOWN: 3 };

        const sortedKeys = [...keys].sort((a, b) => {
            const aRisk = a.risk_assessment?.risk_level || "UNKNOWN";
            const bRisk = b.risk_assessment?.risk_level || "UNKNOWN";

            const priorityDifference =
                (riskPriority[aRisk] ?? 3) - (riskPriority[bRisk] ?? 3);

            if (priorityDifference !== 0) {
                return priorityDifference;
            }

            return (b.risk_assessment?.risk_score || 0) -
                   (a.risk_assessment?.risk_score || 0);
        });

        const visibleKeys = sortedKeys.slice(0, 50);

        if (!visibleKeys.length) {
            tableBody.innerHTML =
                '<tr><td colspan="7">No access keys found for this account.</td></tr>';
            return;
        }

        tableBody.innerHTML = visibleKeys.map(key => {
                        const publicKey = String(key.public_key || "");
            const publicKeyDisplay = publicKey
                ? `${escapeHTML(publicKey.slice(0, 12))}…${escapeHTML(publicKey.slice(-8))}`
                : "Unavailable";

            const publicKeyCell = publicKey
                ? `
                    <div class="public-key-value" title="${escapeHTML(publicKey)}">${publicKeyDisplay}</div>
                    <button
                        type="button"
                        class="copy-public-key-button"
                        data-public-key="${escapeHTML(publicKey)}"
                        aria-label="Copy full public key"
                    >Copy</button>
                `
                : "Unavailable";
            const permission = escapeHTML(key.permission || "Unknown");
            const receiver = escapeHTML(key.receiver_id || "All account permissions");
            const methods = Array.isArray(key.method_names) && key.method_names.length
                ? escapeHTML(key.method_names.join(", "))
                : (key.permission === "FullAccess" ||
                   key.permission === "GasKeyFullAccess"
                    ? "Unrestricted"
                    : "All receiver methods");

            const allowance = key.allowance === null || key.allowance === undefined
                ? "Not applicable"
                : escapeHTML(key.allowance);

            const assessment = key.risk_assessment || {};
            const riskLevel = ["HIGH", "MEDIUM", "LOW"].includes(assessment.risk_level)
                ? assessment.risk_level
                : "UNKNOWN";

            const riskScore = Number.isFinite(Number(assessment.risk_score))
                ? Number(assessment.risk_score)
                : "--";

            const findings = Array.isArray(assessment.findings)
                ? assessment.findings
                : [];

            const reasons = Array.isArray(assessment.reasons)
                ? assessment.reasons
                : [];

            const recommendations = Array.isArray(assessment.recommendations)
                ? assessment.recommendations
                : [];

            const findingHTML = findings.map(finding => {
                const severity = ["HIGH", "MEDIUM", "LOW", "INFO"].includes(
                    finding.severity
                ) ? finding.severity : "INFO";

                const evidence = finding.evidence &&
                    typeof finding.evidence === "object"
                    ? Object.entries(finding.evidence).map(([label, value]) => {
                        const displayValue = Array.isArray(value)
                            ? value.join(", ")
                            : value !== null && typeof value === "object"
                                ? JSON.stringify(value)
                                : String(value ?? "Not available");

                        return `<div><strong>${escapeHTML(label)}:</strong> ${escapeHTML(displayValue)}</div>`;
                    }).join("")
                    : "";

                return `
                    <div class="access-key-finding">
                        <div class="access-key-finding-heading">
                            <strong>${escapeHTML(finding.title || finding.code || "Security finding")}</strong>
                            <span class="finding-severity finding-${severity.toLowerCase()}">${severity}</span>
                        </div>
                        <p>${escapeHTML(finding.description || "No explanation provided.")}</p>
                        ${evidence ? `
                            <div class="access-key-evidence">
                                <strong>Evidence</strong>
                                ${evidence}
                            </div>
                        ` : ""}
                        ${finding.recommendation ? `
                            <p class="access-key-recommendation">
                                <strong>Recommendation:</strong>
                                ${escapeHTML(finding.recommendation)}
                            </p>
                        ` : ""}
                    </div>
                `;
            }).join("");

            const fallbackHTML = [
                ...reasons,
                ...recommendations.map(item => `Recommendation: ${item}`)
            ].map(item => `<div>${escapeHTML(item)}</div>`).join("");

            const explanation = findings.length
                ? findingHTML
                : fallbackHTML;

            const assessmentNote = `
                <div class="access-key-assessment-note">
                    Heuristic assessment: these indicators do not prove compromise.
                </div>
            `;

            return `
                <tr>
                <td class="access-key-public-key">${publicKeyCell}</td>
                <td>${permission}</td>
                    <td>${receiver}</td>
                    <td>${methods}</td>
                    <td>${allowance}</td>
                    <td>
                        <span class="risk-badge risk-${riskLevel.toLowerCase()}">
                            ${riskLevel} (${riskScore})
                        </span>
                    </td>
                    <td>${explanation || "No assessment available."}${assessmentNote}</td>
                </tr>
            `;
        }).join("");

        const note = keys.length > 50
            ? `Showing 50 of ${formatNumber(keys.length)} keys.`
            : `Showing all ${formatNumber(keys.length)} keys.`;

        setText("access-key-table-note", note);
    }

    form.addEventListener("submit", async event => {
        event.preventDefault();

        if (scanRunning) return;

        const accountId = accountInput.value.trim();
        const network = networkInput.value;

        if (!accountId) {
            message.textContent = "Enter a NEAR account ID.";
            accountInput.focus();
            return;
        }

        scanRunning = true;
        scanButton.disabled = true;
        scanButton.textContent = "Scanning...";
        results.hidden = true;
        message.textContent = "Reading public access-key permissions. Large accounts may take a little longer...";
        setStatus("Scanning account...", "");

        try {
            const endpoint =
                `/near/accounts/${encodeURIComponent(accountId)}/access-keys` +
                `?network=${encodeURIComponent(network)}`;

            const response = await fetch(endpoint, {
                method: "GET",
                cache: "no-store",
                headers: { "Accept": "application/json" }
            });

            const result = await response.json();

            if (!response.ok || !result.success || !result.data) {
                throw new Error(
                    result.detail || result.error || `Scan failed (${response.status})`
                );
            }

            const data = result.data;

            if (!Array.isArray(data.keys)) {
                throw new Error("The API returned an invalid access-key list.");
            }

            setText("access-key-total", formatNumber(data.total_keys));
            setText("access-key-full", formatNumber(data.full_access_keys));
            setText("access-key-restricted", formatNumber(data.restricted_keys));
            setText("access-key-pages", formatNumber(data.pages_scanned));

            const riskSummary = data.risk_summary || {};
            setText("access-key-high-risk", formatNumber(riskSummary.high_risk));
            setText("access-key-medium-risk", formatNumber(riskSummary.medium_risk));
            setText("access-key-low-risk", formatNumber(riskSummary.low_risk));

            setText("access-key-account-result", data.account_id);
            setText("access-key-block", formatNumber(data.block_height));
            setText("access-key-data-status", data.data_status || "Unknown");

            const warning = document.getElementById("access-key-warning");
            warning.hidden = Number(data.full_access_keys) === 0;

            renderKeys(data.keys);

            results.hidden = false;
            message.textContent =
                `Scan completed for ${data.account_id} on ${data.network}.`;
            setStatus("Scan complete · Finalized", "is-live");

        } catch (error) {
            console.error("Access-key security scan failed:", error);
            message.textContent = error.message || "Unable to scan this account.";
            setStatus("Scan failed", "is-error");
        } finally {
            scanRunning = false;
            scanButton.disabled = false;
            scanButton.textContent = "Scan Account";
        }
    });
})();

// ==========================================
// AGENTGUARD NEAR MULTI-ACCOUNT SECURITY SCANNER
// ==========================================

(() => {
    const button = document.getElementById("multi-scan-button");
    if (!button) return;

    const accounts = [
        "near",
        "wrap.near",
        "intents.near",
        "social.near",
        "aurora",
        "ref-finance.near",
        "burrow.near"
    ];

    const message = document.getElementById("multi-scan-message");
    const progress = document.getElementById("multi-scan-progress");
    const results = document.getElementById("multi-scan-results");
    const tableBody = document.getElementById("multi-scan-table-body");
    const status = document.getElementById("multi-scan-status");
    const statusDot = document.getElementById("multi-scan-status-dot");
    const warning = document.getElementById("multi-scan-warning");

    let scanning = false;

    function setText(id, value) {
        const element = document.getElementById(id);
        if (element) element.textContent = String(value);
    }

    function setStatus(label, state) {
        status.textContent = label;
        statusDot.classList.remove("is-live", "is-error");
        if (state) statusDot.classList.add(state);
    }

    function createElement(tag, text, className) {
        const element = document.createElement(tag);

        if (text !== null && text !== undefined) {
            element.textContent = String(text);
        }

        if (className) element.className = className;
        return element;
    }

    function createCell(value) {
        return createElement("td", value ?? "N/A");
    }

    async function requestData(url) {
        let lastError;

        for (let attempt = 1; attempt <= 3; attempt++) {
            try {
                const response = await fetch(url, {
                    method: "GET",
                    cache: "no-store",
                    headers: { "Accept": "application/json" }
                });

                const body = await response.json();

                if (!response.ok || !body.success || !body.data) {
                    throw new Error(
                        body.detail || body.error || `HTTP ${response.status}`
                    );
                }

                return body.data;
            } catch (error) {
                lastError = error;

                if (attempt < 3) {
                    await new Promise(resolve => setTimeout(resolve, 2000));
                }
            }
        }

        throw lastError || new Error("Request failed.");
    }

    function assessAccount(keyData) {
        const invalid = {
            valid: false,
            level: "UNASSESSED",
            score: null,
            findings: [],
            recommendations: []
        };

        if (!keyData ||
            keyData.data_status !== "finalized" ||
            keyData.has_more !== false ||
            !Array.isArray(keyData.keys) ||
            !keyData.risk_summary) {
            return invalid;
        }

        const keys = keyData.keys;
        const total = Number(keyData.total_keys);
        const assessed = Number(keyData.risk_summary.assessed_keys);

        if (!Number.isInteger(total) ||
            total !== keys.length ||
            assessed !== keys.length) {
            return invalid;
        }

        const levels = ["LOW", "MEDIUM", "HIGH"];

        const validKeys = keys.every(key => {
            const assessment = key && key.risk_assessment;

            return assessment &&
                levels.includes(assessment.risk_level) &&
                Number.isFinite(Number(assessment.risk_score)) &&
                Number(assessment.risk_score) >= 0 &&
                Number(assessment.risk_score) <= 100;
        });

        if (!validKeys) return invalid;

        const assessments = keys.map(key => key.risk_assessment);

        const score = assessments.length
            ? Math.max(...assessments.map(item => Number(item.risk_score)))
            : 0;

        let level = "LOW";

        if (assessments.some(item => item.risk_level === "HIGH")) {
            level = "HIGH";
        } else if (assessments.some(item => item.risk_level === "MEDIUM")) {
            level = "MEDIUM";
        }

        const unique = values => [...new Set(
            values.filter(value => typeof value === "string" && value.trim())
        )];

        const findings = unique(
            assessments.flatMap(item => item.reasons || [])
        );

        const recommendations = unique(
            assessments.flatMap(item => item.recommendations || [])
        );

        if (!findings.length) {
            findings.push(
                "No access-key risk findings were returned for this finalized snapshot."
            );
        }

        if (!recommendations.length) {
            recommendations.push(
                "Continue monitoring permissions and re-scan after account changes."
            );
        }

        return {
            valid: true,
            level,
            score,
            findings,
            recommendations
        };
    }

    function addList(container, title, items) {
        container.appendChild(createElement("h5", title));

        const list = document.createElement("ul");

        items.forEach(item => {
            list.appendChild(createElement("li", item));
        });

        container.appendChild(list);
    }

    function addAccountRow(account, accountData, keyData, error) {
        const assessment = assessAccount(keyData);

        const complete = Boolean(accountData && assessment.valid);
        const partial = Boolean(accountData || keyData);

        const row = document.createElement("tr");

        row.appendChild(createCell(account));

        row.appendChild(createCell(
            accountData ? accountData.balance_near : "Unavailable"
        ));

        row.appendChild(createCell(
            keyData && Array.isArray(keyData.keys)
                ? keyData.keys.length.toLocaleString()
                : "Unavailable"
        ));

        row.appendChild(createCell(
            keyData ? Number(keyData.full_access_keys || 0).toLocaleString() : "Unavailable"
        ));

        row.appendChild(createCell(
            keyData ? Number(keyData.restricted_keys || 0).toLocaleString() : "Unavailable"
        ));

        const riskCell = document.createElement("td");
        const badge = createElement(
            "span",
            assessment.level,
            "risk-badge risk-" + assessment.level.toLowerCase()
        );
        riskCell.appendChild(badge);
        row.appendChild(riskCell);

        row.appendChild(createCell(
            assessment.valid ? assessment.score + " / 100" : "N/A"
        ));

        row.appendChild(createCell(
            complete ? "Complete" : partial ? "Partial" : "Failed"
        ));

        tableBody.appendChild(row);

        // Expandable evidence and recommendations.
        const detailRow = document.createElement("tr");
        detailRow.className = "multi-account-details-row";
        const detailCell = document.createElement("td");
        detailCell.colSpan = 8;

        const details = document.createElement("details");
        details.className = "multi-account-details";

        const summary = createElement(
            "summary",
            "View findings, recommendations and evidence"
        );
        details.appendChild(summary);

        const content = createElement("div", null, "multi-account-details-content");

        if (assessment.valid) {
            addList(content, "Findings", assessment.findings);
            addList(content, "Recommendations", assessment.recommendations);

            const evidence = createElement("div", null, "multi-account-evidence");

            evidence.appendChild(createElement(
                "p",
                `Assessed keys: ${keyData.risk_summary.assessed_keys}`
            ));

            evidence.appendChild(createElement(
                "p",
                `Pages scanned: ${keyData.pages_scanned ?? "N/A"}`
            ));

            evidence.appendChild(createElement(
                "p",
                `Finalized block height: ${keyData.block_height ?? "N/A"}`
            ));

            evidence.appendChild(createElement(
                "p",
                `Finalized block hash: ${keyData.block_hash ?? "N/A"}`
            ));

            evidence.appendChild(createElement(
                "p",
                `Data status: ${keyData.data_status}`
            ));

            content.appendChild(evidence);
        } else {
            content.appendChild(createElement(
                "p",
                "Risk assessment unavailable. Complete account information and validated finalized access-key data are required."
            ));

            if (error) {
                content.appendChild(createElement("p", error));
            }
        }

        details.appendChild(content);
        detailCell.appendChild(details);
        detailRow.appendChild(detailCell);
        tableBody.appendChild(detailRow);

        if (error) {
            console.warn(`NEAR scan issue for ${account}:`, error);
        }

        return {
            complete,
            assessment
        };
    }

    button.addEventListener("click", async () => {
        if (scanning) return;

        scanning = true;
        button.disabled = true;
        button.textContent = "Scanning...";
        tableBody.replaceChildren();
        results.hidden = false;
        warning.hidden = true;

        let fullAccessTotal = 0;
        let restrictedTotal = 0;
        let successfulAccounts = 0;
        let reviewAccounts = 0;
        let unassessedAccounts = 0;

        setText("multi-total-accounts", "0 / 7");
        setText("multi-full-access", "0");
        setText("multi-restricted", "0");
        setText("multi-review-count", "0");

        message.textContent =
            "Connecting to NEAR Mainnet and inspecting public account data...";

        setStatus("Scanning...", "");

        try {
            for (let index = 0; index < accounts.length; index++) {
                const account = accounts[index];

                progress.textContent =
                    `Scanning ${index + 1} of 7: ${account}`;

                message.textContent =
                    `Retrieving account details and access-key permissions for ${account}...`;

                let accountData = null;
                let keyData = null;
                const errors = [];

                try {
                    accountData = await requestData(
                        `/near/accounts/${encodeURIComponent(account)}?network=mainnet`
                    );
                } catch (error) {
                    errors.push(`Account details: ${error.message}`);
                }

                try {
                    keyData = await requestData(
                        `/near/accounts/${encodeURIComponent(account)}/access-keys?network=mainnet`
                    );
                } catch (error) {
                    errors.push(`Access keys: ${error.message}`);
                }

                const result = addAccountRow(
                    account,
                    accountData,
                    keyData,
                    errors.join("; ")
                );

                if (result.complete) successfulAccounts++;

                if (!result.assessment.valid) {
                    unassessedAccounts++;
                } else {
                    if (keyData) {
                        fullAccessTotal += Number(keyData.full_access_keys) || 0;
                        restrictedTotal += Number(keyData.restricted_keys) || 0;
                    }

                    if (["HIGH", "MEDIUM"].includes(result.assessment.level)) {
                        reviewAccounts++;
                    }
                }

                setText("multi-total-accounts", `${successfulAccounts} / 7`);
                setText("multi-full-access", fullAccessTotal.toLocaleString());
                setText("multi-restricted", restrictedTotal.toLocaleString());
                setText("multi-review-count", reviewAccounts.toLocaleString());

                warning.hidden = fullAccessTotal === 0 && reviewAccounts === 0;
            }

            const complete = successfulAccounts === accounts.length;

            progress.textContent =
                `${successfulAccounts} of 7 accounts fully scanned · ${unassessedAccounts} unassessed.`;

            message.textContent = complete
                ? "All seven accounts have been scanned and their finalized access-key assessments validated."
                : `${successfulAccounts} of 7 accounts completed fully. ${unassessedAccounts} account assessments are unavailable or incomplete.`;

            setStatus(
                complete ? "Scan complete · Mainnet" : "Scan completed with errors",
                complete ? "is-live" : "is-error"
            );

        } catch (error) {
            console.error("Multi-account scan failed:", error);
            message.textContent = error.message || "Multi-account scan failed.";
            setStatus("Scan failed", "is-error");

        } finally {
            scanning = false;
            button.disabled = false;
            button.textContent = "Scan All Seven Accounts";
        }
    });
})();
// AGENTGUARD NEAR TRANSACTION INVESTIGATOR
// ==========================================

(function initializeNearTransactionInvestigator() {
    const form = document.getElementById("near-investigator-form");

    if (!form) return;

    const button = document.getElementById("near-investigator-button");
    const message = document.getElementById("near-investigator-message");
    const results = document.getElementById("near-investigator-results");
    const status = document.getElementById("near-investigator-status");
    const statusDot = document.getElementById("near-investigator-status-dot");

    function setStatus(label, state) {
        status.textContent = label;
        statusDot.className = "near-investigator-status-dot " + state;
    }

    function makeElement(tag, text, className) {
        const element = document.createElement(tag);

        if (text !== null && text !== undefined) {
            element.textContent = String(text);
        }

        if (className) {
            element.className = className;
        }

        return element;
    }

    function makeMetric(label, value, primary = false) {
        const card = makeElement(
            "div",
            null,
            "near-network-metric" + (primary ? " near-network-primary" : "")
        );

        card.appendChild(makeElement("span", label));
        card.appendChild(makeElement("strong", value ?? "--"));

        return card;
    }

    function renderEvidence(evidence) {
        const details = makeElement("details", null, "near-investigator-evidence");
        const summary = makeElement("summary", "View supporting evidence");
        const content = makeElement("pre", JSON.stringify(evidence ?? {}, null, 2));

        details.append(summary, content);

        return details;
    }

    function renderFindings(findings) {
        const container = document.getElementById("near-investigator-findings");
        container.replaceChildren();

        if (!Array.isArray(findings) || findings.length === 0) {
            container.appendChild(
                makeElement(
                    "p",
                    "No classified findings were produced from the available transaction evidence.",
                    "near-investigator-empty"
                )
            );
            return;
        }

        findings.forEach((finding) => {
            const severity = String(finding.severity || "INFO").toLowerCase();

            const card = makeElement(
                "article",
                null,
                "near-investigator-finding severity-" + severity
            );

            const heading = makeElement("div", null, "near-investigator-finding-heading");
            const title = makeElement("h5", finding.title || finding.id || "Security finding");
            const badge = makeElement("span", severity.toUpperCase(), "near-investigator-severity");

            heading.append(title, badge);

            card.appendChild(heading);
            card.appendChild(
                makeElement("p", finding.description || "No additional description available.")
            );

            if (finding.category) {
                card.appendChild(
                    makeElement("small", String(finding.category).replaceAll("_", " "))
                );
            }

            if (finding.evidence) {
                card.appendChild(renderEvidence(finding.evidence));
            }

            container.appendChild(card);
        });
    }


    function renderInteractions(interactions) {
        const container = document.getElementById("near-investigator-interactions");
        container.replaceChildren();

        if (!Array.isArray(interactions) || interactions.length === 0) {
            container.appendChild(
                makeElement("p", "No additional contract interactions were identified.")
            );
            return;
        }

        const stageLabels = {
            AUTHORIZED_AND_EXECUTED: "Authorized + executed",
            AUTHORIZED_ONLY: "Authorization observed",
            RECEIPT_EXECUTION_ONLY: "Receipt execution observed"
        };

        interactions.forEach((interaction) => {
            const card = makeElement(
                "article",
                null,
                "near-investigator-interaction"
            );

            card.appendChild(
                makeElement("strong", interaction.action || "Action")
            );

            if (interaction.sender_id) {
                card.appendChild(
                    makeElement("span", "Delegated sender: " + interaction.sender_id)
                );
            }

            if (interaction.receiver_id) {
                card.appendChild(
                    makeElement("span", "Receiver: " + interaction.receiver_id)
                );
            }

            if (interaction.public_key) {
                card.appendChild(
                    makeElement("span", "Authorizing public key: " + interaction.public_key)
                );
            }

            if (interaction.method_name) {
                card.appendChild(
                    makeElement("span", "Method: " + interaction.method_name)
                );
            }

            if (interaction.attached_deposit_yocto !== undefined) {
                card.appendChild(
                    makeElement(
                        "span",
                        "Attached deposit: " +
                        interaction.attached_deposit_yocto +
                        " yoctoNEAR"
                    )
                );
            }

            if (interaction.transfer_yocto !== undefined) {
                card.appendChild(
                    makeElement(
                        "span",
                        "Transfer: " + interaction.transfer_yocto + " yoctoNEAR"
                    )
                );
            }

            const hasCorrelation =
                typeof interaction.authorization_observed === "boolean" ||
                typeof interaction.execution_observed === "boolean";

            if (hasCorrelation) {
                const correlation = makeElement(
                    "div",
                    null,
                    "near-investigator-correlation"
                );

                const authorizationState =
                    interaction.authorization_observed === true
                        ? "Observed"
                        : "Not observed";

                const executionState =
                    interaction.execution_observed === true
                        ? "Observed"
                        : "Not observed";

                correlation.append(
                    makeElement("span", "Authorization: " + authorizationState),
                    makeElement("span", "Execution: " + executionState)
                );

                card.appendChild(correlation);

                if (stageLabels[interaction.stage]) {
                    card.appendChild(
                        makeElement("small", stageLabels[interaction.stage])
                    );
                }

                if (interaction.authorization_evidence) {
                    card.appendChild(
                        makeElement(
                            "small",
                            "Authorization evidence: " +
                            interaction.authorization_evidence,
                            "near-investigator-evidence-reference"
                        )
                    );
                }

                if (interaction.execution_evidence) {
                    card.appendChild(
                        makeElement(
                            "small",
                            "Execution evidence: " +
                            interaction.execution_evidence,
                            "near-investigator-evidence-reference"
                        )
                    );
                }

            } else if (interaction.evidence_source) {
                card.appendChild(
                    makeElement(
                        "small",
                        "Evidence: " + interaction.evidence_source
                    )
                );
            }

            container.appendChild(card);
        });
    }


    function renderAccounts(accounts) {
        const container = document.getElementById("near-investigator-accounts");
        container.replaceChildren();

        if (!Array.isArray(accounts) || accounts.length === 0) {
            container.appendChild(makeElement("span", "No account information available."));
            return;
        }

        accounts.forEach((account) => {
            container.appendChild(
                makeElement("span", account, "near-investigator-account")
            );
        });
    }

    function renderReport(data) {
        document.getElementById("near-investigator-metrics").replaceChildren(
            makeMetric("Transaction Execution", data.transaction_execution_status),
            makeMetric("Total Receipts", data.receipt_summary?.total ?? 0),
            makeMetric("Failed Receipts", data.receipt_summary?.failed ?? 0),
            makeMetric("Unresolved Receipts", data.receipt_summary?.unresolved ?? 0, true)
        );

        document.getElementById("near-investigator-assessment").textContent =
            String(data.assessment || "Not available").replaceAll("_", " ");

        document.getElementById("near-investigator-confidence").textContent =
            data.investigation_complete ? "Complete" : "Limited";

        document.getElementById("near-investigator-verdict").textContent =
            data.threat_verdict || "NOT DETERMINED";

        renderFindings(data.findings);
        renderInteractions(data.contract_interactions);
        renderAccounts(data.involved_accounts);

        results.hidden = false;
    }


    form.addEventListener("submit", async function (event) {
        event.preventDefault();

        const transactionHash =
            document.getElementById("near-investigator-hash").value.trim();

        const senderAccount =
            document.getElementById("near-investigator-sender").value.trim();

        const network =
            document.getElementById("near-investigator-network").value;

        if (!transactionHash || !senderAccount) {
            message.textContent = "Enter both the transaction hash and sender account.";
            return;
        }

        button.disabled = true;
        button.textContent = "Investigating...";
        message.textContent = "Retrieving finalized transaction and receipt evidence...";
        results.hidden = true;

        setStatus("Investigation in progress", "is-loading");

        try {
            const query = new URLSearchParams({
                sender_account_id: senderAccount,
                network: network
            });

            const endpoint =
                "/near/transactions/" +
                encodeURIComponent(transactionHash) +
                "/analysis?" +
                query.toString();

            const response = await fetch(endpoint, {
                method: "GET",
                cache: "no-store",
                headers: {
                    "Accept": "application/json"
                }
            });

            const payload = await response.json();

            if (!response.ok || !payload.success || !payload.data) {
                throw new Error(
                    payload.detail ||
                    "Transaction investigation failed. Verify the transaction details."
                );
            }

            renderReport(payload.data);

            message.textContent =
                "Investigation completed using finalized NEAR blockchain data.";

            setStatus("Investigation complete", "is-live");

        } catch (error) {
            console.error("NEAR transaction investigation failed:", error);

            message.textContent =
                error.message || "Unable to investigate this transaction.";

            setStatus("Investigation failed", "is-error");

        } finally {
            button.disabled = false;
            button.textContent = "Investigate Transaction";
        }
    });
})();

// ACCOUNT PASSWORD VISIBILITY
(function () {
    const password = document.getElementById("accountPassword");
    const toggle = document.getElementById("toggleAccountPassword");

    if (!password || !toggle) return;

    toggle.addEventListener("click", function () {
        const showing = password.type === "text";

        password.type = showing ? "password" : "text";
        toggle.textContent = showing ? "Show password" : "Hide password";
        toggle.setAttribute("aria-pressed", String(!showing));
    });
})();

// PASSWORD RESET FORM HANDLERS
(function () {
    const requestButton = document.getElementById("requestPasswordReset");
    const completeButton = document.getElementById("completePasswordReset");
    const email = document.getElementById("accountEmail");
    const token = document.getElementById("passwordResetToken");
    const password = document.getElementById("newAccountPassword");
    const confirmation = document.getElementById("confirmAccountPassword");
    const status = document.getElementById("passwordResetStatus");
    const recoveryPanel = document.getElementById("passwordRecoveryPanel");

    function setupVisibility(input, button) {
        if (!input || !button) return;

        button.addEventListener("click", function () {
            const showing = input.type === "text";
            input.type = showing ? "password" : "text";
            button.textContent = showing ? "Show password" : "Hide password";
            button.setAttribute("aria-pressed", String(!showing));
        });
    }

    setupVisibility(
        password,
        document.getElementById("toggleNewAccountPassword")
    );

    setupVisibility(
        confirmation,
        document.getElementById("toggleConfirmAccountPassword")
    );

    if (requestButton) {
        requestButton.addEventListener("click", async function () {
            if (recoveryPanel) recoveryPanel.classList.remove("hidden");
            try {
                const data = await authPost(
                    "/auth/password-reset/request",
                    { email: email.value }
                );
                status.textContent = data.message;
            } catch (error) {
                status.textContent = error.message;
            }
        });
    }

    if (completeButton) {
        completeButton.addEventListener("click", async function () {
            if (password.value !== confirmation.value) {
                status.textContent = "The passwords do not match.";
                return;
            }

            if (password.value.length < 12 || password.value.length > 128) {
                status.textContent =
                    "Password must contain between 12 and 128 characters.";
                return;
            }

            try {
                const data = await authPost(
                    "/auth/password-reset/complete",
                    {
                        token: token.value.trim(),
                        password: password.value
                    }
                );

                status.textContent = data.message;
                token.value = "";
                password.value = "";
                confirmation.value = "";
            } catch (error) {
                status.textContent = error.message;
            }
        });
    }
})();


// NEAR MARKET INTELLIGENCE — INTERACTIVE INFINITE CAROUSEL
(() => {
    const track = document.getElementById("nearMarketTrack");
    const prev = document.getElementById("nearMarketPrev");
    const next = document.getElementById("nearMarketNext");
    const dotsContainer = document.getElementById("nearMarketDots");
    const viewport = track?.parentElement;

    if (!track || !viewport) return;

    const originalCards = Array.from(track.children);
    const originalCardCount = originalCards.length;
    const duration = 30000;

    if (originalCardCount < 2) return;

    const stepDuration = duration / originalCardCount;

    originalCards.forEach(card => {
        const clone = card.cloneNode(true);
        clone.removeAttribute("id");
        clone.setAttribute("aria-hidden", "true");
        clone.querySelectorAll("[id]").forEach(el => el.removeAttribute("id"));
        track.appendChild(clone);
    });

    syncNearMarketCarouselClones();

    track.style.animation =
        `agentGuardContinuousSlide ${duration}ms linear infinite`;

    const dots = [];

    if (dotsContainer) {
        dotsContainer.replaceChildren();

        originalCards.forEach((card, index) => {
            const dot = document.createElement("button");

            dot.type = "button";
            dot.className = "near-market-dot";
            dot.setAttribute("aria-label", `Show market card ${index + 1}`);
            dot.addEventListener("click", () => {
                const animation = track.getAnimations()[0];

                if (animation) {
                    animation.currentTime = index * stepDuration;
                    animation.play();
                    updateDots();
                }
            });

            dotsContainer.appendChild(dot);
            dots.push(dot);
        });
    }

    function updateDots() {
        const animation = track.getAnimations()[0];
        if (!animation || !dots.length) return;

        const time = Number(animation.currentTime) || 0;
        const normalizedTime = ((time % duration) + duration) % duration;
        const activeIndex = Math.floor(normalizedTime / stepDuration);

        dots.forEach((dot, index) => {
            const active = index === activeIndex;
            dot.classList.toggle("active", active);

            if (active) {
                dot.setAttribute("aria-current", "true");
            } else {
                dot.removeAttribute("aria-current");
            }
        });
    }

    function moveNearCarousel(direction) {
        const animation = track.getAnimations()[0];

        if (animation) {
            animation.currentTime =
                (Number(animation.currentTime) || 0) +
                direction * stepDuration;

            animation.play();
            updateDots();
        }
    }

    prev?.addEventListener("click", () => moveNearCarousel(-1));
    next?.addEventListener("click", () => moveNearCarousel(1));

    viewport.addEventListener("mouseenter", () => {
        track.style.animationPlayState = "paused";
    });

    viewport.addEventListener("mouseleave", () => {
        track.style.animationPlayState = "running";
    });

    viewport.addEventListener("focusin", () => {
        track.style.animationPlayState = "paused";
    });

    viewport.addEventListener("focusout", () => {
        track.style.animationPlayState = "running";
    });

    updateDots();
    window.setInterval(updateDots, 150);
})();

// ==========================================
(function initializeDeveloperPlatform() {
// DEVELOPER PLATFORM — API KEY MANAGEMENT
// ==========================================

const developerKeyName = document.getElementById("developerKeyName");
const createDeveloperKeyButton = document.getElementById("createDeveloperKey");
const refreshDeveloperKeysButton = document.getElementById("refreshDeveloperKeys");
const developerKeyStatus = document.getElementById("developerKeyStatus");
const developerKeyList = document.getElementById("developerKeyList");
const developerNewKeyPanel = document.getElementById("developerNewKeyPanel");
const developerNewKey = document.getElementById("developerNewKey");
const developerCopyStatus = document.getElementById("developerCopyStatus");

function developerDate(timestamp) {
    if (!timestamp) return "Never";
    const date = new Date(Number(timestamp) * 1000);
    return Number.isNaN(date.getTime()) ? "Unknown" : date.toLocaleString();
}

function developerEscape(value) {
    return String(value ?? "").replace(/[&<>"']/g, character => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;"
    })[character]);
}

function clearDeveloperApiKeys() {
    developerKeyList.replaceChildren();
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = 6;
    cell.textContent = "Log in to load your API keys.";
    row.appendChild(cell);
    developerKeyList.appendChild(row);

    document.getElementById("developerActiveCount").textContent = "—";
    document.getElementById("developerRevokedCount").textContent = "—";
    document.getElementById("developerLastActivity").textContent = "—";

    developerKeyStatus.textContent = "Log in to manage your developer API keys.";
    developerNewKey.value = "";
    developerNewKeyPanel.classList.add("hidden");
}

async function developerResponse(response) {
    const data = await response.json().catch(() => ({}));

    if (!response.ok) {
        const detail = data.detail;
        const message = typeof detail === "string"
            ? detail
            : "Request failed with status " + response.status;
        throw new Error(message);
    }

    return data;
}

async function loadDeveloperApiKeys() {
    developerKeyStatus.textContent = "Loading your API keys...";

    try {
        const response = await fetch("/developer/api-keys", {
            method: "GET",
            credentials: "same-origin"
        });

        const data = await developerResponse(response);
        const keys = Array.isArray(data.api_keys) ? data.api_keys : [];

        developerKeyList.replaceChildren();

        let activeCount = 0;
        let revokedCount = 0;
        let latestActivity = 0;

        if (!keys.length) {
            const row = document.createElement("tr");
            const cell = document.createElement("td");
            cell.colSpan = 6;
            cell.textContent = "No API keys found. Generate your first key above.";
            row.appendChild(cell);
            developerKeyList.appendChild(row);
        }

        keys.forEach(key => {
            const revoked = Boolean(key.revoked_at);

            if (revoked) {
                revokedCount++;
            } else {
                activeCount++;
            }

            if (key.last_used_at && Number(key.last_used_at) > latestActivity) {
                latestActivity = Number(key.last_used_at);
            }

            const row = document.createElement("tr");

            const values = [
                key.name,
                key.key_prefix,
                developerDate(key.created_at),
                developerDate(key.last_used_at)
            ];

            values.forEach(value => {
                const cell = document.createElement("td");
                cell.textContent = value || "—";
                row.appendChild(cell);
            });

            const statusCell = document.createElement("td");
            const statusBadge = document.createElement("span");
            statusBadge.className = revoked
                ? "developer-key-status revoked"
                : "developer-key-status active";
            statusBadge.textContent = revoked ? "Revoked" : "Active";
            statusCell.appendChild(statusBadge);
            row.appendChild(statusCell);

            const actionCell = document.createElement("td");

            if (!revoked) {
                const revokeButton = document.createElement("button");
                revokeButton.type = "button";
                revokeButton.className = "developer-revoke-button";
                revokeButton.textContent = "Revoke";
                revokeButton.addEventListener("click", () => revokeDeveloperKey(key.id, key.name));
                const limitsButton = document.createElement("button");
                limitsButton.type = "button";
                limitsButton.className = "developer-revoke-button developer-limits-button";
                limitsButton.textContent = "Limits";
                limitsButton.addEventListener("click", () => toggleAgentPolicyEditor(key, row));
                actionCell.append(limitsButton, revokeButton);
            } else {
                actionCell.textContent = "—";
            }

            row.appendChild(actionCell);
            developerKeyList.appendChild(row);
        });

        document.getElementById("developerActiveCount").textContent = activeCount;
        document.getElementById("developerRevokedCount").textContent = revokedCount;
        document.getElementById("developerLastActivity").textContent =
            latestActivity ? developerDate(latestActivity) : "No activity";

        developerKeyStatus.textContent =
            "Loaded " + keys.length + " API key record(s) for your account.";

    } catch (error) {
        developerKeyStatus.textContent = error.message;
        developerKeyList.replaceChildren();

        const row = document.createElement("tr");
        const cell = document.createElement("td");
        cell.colSpan = 6;
        cell.textContent = error.message;
        row.appendChild(cell);
        developerKeyList.appendChild(row);
    }
}

async function createDeveloperApiKey() {
    const name = developerKeyName.value.trim();

    if (!name) {
        developerKeyStatus.textContent = "Enter a name for your API key.";
        developerKeyName.focus();
        return;
    }

    createDeveloperKeyButton.disabled = true;
    developerKeyStatus.textContent = "Generating your API key...";

    try {
        const data = await authPost("/developer/api-keys", { name });

        developerNewKey.value = data.api_key;
        developerNewKey.type = "password";
        developerNewKeyPanel.classList.remove("hidden");
        developerCopyStatus.textContent = data.warning ||
            "Copy this key now. It cannot be displayed again.";

        developerKeyName.value = "";
        developerKeyStatus.textContent = "API key created successfully.";

        await loadDeveloperApiKeys();

        developerNewKeyPanel.classList.remove("hidden");

    } catch (error) {
        developerKeyStatus.textContent = error.message;
    } finally {
        createDeveloperKeyButton.disabled = false;
    }
}

async function revokeDeveloperKey(keyId, keyName) {
    if (!window.confirm("Revoke the API key '" + keyName + "'? This cannot be undone.")) {
        return;
    }

    developerKeyStatus.textContent = "Revoking API key...";

    try {
        const response = await fetch("/developer/api-keys/" + encodeURIComponent(keyId), {
            method: "DELETE",
            credentials: "same-origin",
            headers: authHeaders()
        });

        const data = await developerResponse(response);
        developerKeyStatus.textContent = data.message || "API key revoked.";
        await loadDeveloperApiKeys();

    } catch (error) {
        developerKeyStatus.textContent = error.message;
    }
}

createDeveloperKeyButton.addEventListener("click", createDeveloperApiKey);
refreshDeveloperKeysButton.addEventListener("click", loadDeveloperApiKeys);

document.getElementById("toggleDeveloperKey").addEventListener("click", () => {
    const visible = developerNewKey.type === "text";
    developerNewKey.type = visible ? "password" : "text";
    document.getElementById("toggleDeveloperKey").textContent =
        visible ? "Show" : "Hide";
});

document.getElementById("copyDeveloperKey").addEventListener("click", async () => {
    try {
        await navigator.clipboard.writeText(developerNewKey.value);
        developerCopyStatus.textContent = "API key copied. Store it securely.";
    } catch (error) {
        developerCopyStatus.textContent =
            "Clipboard access unavailable. Select and copy the key manually.";
        developerNewKey.type = "text";
        developerNewKey.select();
    }
});

document.getElementById("dismissDeveloperKey").addEventListener("click", () => {
    developerNewKey.value = "";
    developerNewKeyPanel.classList.add("hidden");
    developerNewKey.type = "password";
    developerCopyStatus.textContent = "";
});

document.querySelectorAll(".developer-copy-code").forEach(button => {
    button.addEventListener("click", async () => {
        const target = document.getElementById(button.dataset.copyTarget);
        if (!target) return;

        try {
            await navigator.clipboard.writeText(target.textContent);
            button.textContent = "Copied!";
            window.setTimeout(() => button.textContent = "Copy", 1500);
        } catch (error) {
            button.textContent = "Select text";
        }
    });
});



// DEVELOPER API ANALYTICS

const developerAnalyticsStatus =
    document.getElementById("developerAnalyticsStatus");

const developerAnalyticsEvents =
    document.getElementById("developerAnalyticsEvents");

function clearDeveloperAnalytics() {
    const fields = [
        "analyticsTotalInspections",
        "analyticsPermitted",
        "analyticsApprovalRequired",
        "analyticsRejected",
        "analyticsRateLimits",
        "analyticsDuplicates",
        "analyticsAverageRisk",
        "analyticsHighestRisk"
    ];

    fields.forEach(id => {
        const element = document.getElementById(id);
        if (element) element.textContent = "?";
    });

    if (developerAnalyticsEvents) {
        developerAnalyticsEvents.replaceChildren();

        const row = document.createElement("tr");
        const cell = document.createElement("td");

        cell.colSpan = 6;
        cell.textContent = "Log in to load recent activity.";

        row.appendChild(cell);
        developerAnalyticsEvents.appendChild(row);
    }

    if (developerAnalyticsStatus) {
        developerAnalyticsStatus.textContent =
            "Log in to view your API analytics.";
    }
}

function analyticsValue(value) {
    return value === null || value === undefined
        ? "?"
        : String(value);
}

async function loadDeveloperAnalytics() {
    if (!developerAnalyticsStatus || !developerAnalyticsEvents) return;

    developerAnalyticsStatus.textContent =
        "Loading your developer analytics...";

    try {
        const response = await fetch("/developer/analytics?limit=50", {
            method: "GET",
            credentials: "same-origin"
        });

        const data = await developerResponse(response);
        const analytics = data.analytics || {};
        const summary = analytics.summary || {};

        const values = {
            analyticsTotalInspections: summary.total_inspections,
            analyticsPermitted: summary.permitted,
            analyticsApprovalRequired: summary.approval_required,
            analyticsRejected: summary.rejected,
            analyticsRateLimits: summary.rate_limit_events,
            analyticsDuplicates: summary.duplicate_inspections,
            analyticsAverageRisk: summary.average_risk_score,
            analyticsHighestRisk: summary.highest_risk_score
        };

        Object.entries(values).forEach(([id, value]) => {
            const element = document.getElementById(id);
            if (!element) return;

            element.textContent = analyticsValue(value);
        });

        developerAnalyticsEvents.replaceChildren();

        const events = Array.isArray(analytics.recent_events)
            ? analytics.recent_events
            : [];

        if (!events.length) {
            const row = document.createElement("tr");
            const cell = document.createElement("td");

            cell.colSpan = 6;
            cell.textContent = "No API activity recorded yet.";

            row.appendChild(cell);
            developerAnalyticsEvents.appendChild(row);
        }

        events.forEach(event => {
            const row = document.createElement("tr");

            const eventName = event.event_type === "RATE_LIMIT"
                ? "Rate Limit"
                : event.event_type === "INSPECTION"
                    ? "Inspection"
                    : analyticsValue(event.event_type);

            const decision = event.gateway_status || "?";

            const cells = [
                developerDate(event.created_at),
                event.api_key_name || "Unknown key",
                eventName,
                decision,
                analyticsValue(event.risk_score),
                analyticsValue(event.http_status)
            ];

            cells.forEach(value => {
                const cell = document.createElement("td");
                cell.textContent = String(value);
                row.appendChild(cell);
            });

            developerAnalyticsEvents.appendChild(row);
        });

        developerAnalyticsStatus.textContent =
            "Analytics updated successfully. Showing " +
            events.length + " recent event(s).";

    } catch (error) {
        developerAnalyticsStatus.textContent = error.message;

        developerAnalyticsEvents.replaceChildren();

        const row = document.createElement("tr");
        const cell = document.createElement("td");

        cell.colSpan = 6;
        cell.textContent = error.message;

        row.appendChild(cell);
        developerAnalyticsEvents.appendChild(row);
    }
}

document.getElementById("refreshDeveloperAnalytics")
    .addEventListener("click", loadDeveloperAnalytics);


// Load metadata on page entry. Unauthenticated visitors receive
// the normal login-required response; no raw keys are returned.
window.agentGuardDeveloperPlatform = Object.freeze({
    loadDeveloperApiKeys,
    clearDeveloperApiKeys,
    loadDeveloperAnalytics,
    clearDeveloperAnalytics
});

loadDeveloperApiKeys();
loadDeveloperAnalytics();


// ==========================================

})();

// AGENTGUARD NEAR WALLET BEHAVIOUR INVESTIGATOR
// ==========================================

(function initializeNearWalletBehavior() {
    const form = document.getElementById("wallet-behavior-form");
    if (!form) return;

    const rows = document.getElementById("wallet-behavior-rows");
    const addButton = document.getElementById("wallet-behavior-add");
    const submitButton = document.getElementById("wallet-behavior-submit");
    const message = document.getElementById("wallet-behavior-message");
    const results = document.getElementById("wallet-behavior-results");
    const status = document.getElementById("wallet-behavior-status");
    const statusDot = document.getElementById("wallet-behavior-status-dot");
    const sampleCount = document.getElementById("wallet-behavior-sample-count");
    const accountInput = document.getElementById("wallet-behavior-account");
    let previousAccountId = accountInput.value.trim();

    const MAX_SAMPLES = 20;

    function element(tag, value, className) {
        const node = document.createElement(tag);
        if (value !== undefined && value !== null) {
            node.textContent = String(value);
        }
        if (className) node.className = className;
        return node;
    }

    function setStatus(label, state) {
        status.textContent = label;
        statusDot.className = "near-investigator-status-dot " + state;
    }

    function updateCount() {
        const count = rows.querySelectorAll(".wallet-behavior-row").length;
        sampleCount.textContent = count + " / " + MAX_SAMPLES + " samples";
        addButton.disabled = count >= MAX_SAMPLES;
    }

    function invalidateReport() {
        if (results.hidden) return;

        results.hidden = true;
        message.textContent = "Your inputs have changed. Investigate again to generate an updated report.";
        setStatus("Results outdated", "");
    }

    function addRow() {
        if (rows.querySelectorAll(".wallet-behavior-row").length >= MAX_SAMPLES) {
            message.textContent = "The maximum is 20 transaction samples.";
            return;
        }

        const row = element("div", null, "wallet-behavior-row");

        const hashField = element("div", null, "near-investigator-field");
        const hashLabel = element("label", "Transaction Hash");
        const hashInput = element("input");
        hashInput.type = "text";
        hashInput.placeholder = "Finalized transaction hash";
        hashInput.maxLength = 50;
        hashInput.autocomplete = "off";
        hashInput.autocapitalize = "off";
        hashInput.spellcheck = false;
        hashInput.required = true;
        hashInput.dataset.field = "hash";
        hashLabel.appendChild(hashInput);
        hashField.appendChild(hashLabel);

        const senderField = element("div", null, "near-investigator-field");
        const senderLabel = element("label", "Sender Account ID");
        const senderInput = element("input");
        senderInput.type = "text";
        senderInput.placeholder = "example.near";
        senderInput.value = accountInput.value.trim();
        senderInput.dataset.autoPopulated = "true";
        senderInput.dataset.sourceAccountId = accountInput.value.trim();

        senderInput.addEventListener("input", function () {
            senderInput.dataset.autoPopulated = "false";
            delete senderInput.dataset.sourceAccountId;
        });
        senderInput.maxLength = 64;
        senderInput.autocomplete = "off";
        senderInput.autocapitalize = "off";
        senderInput.spellcheck = false;
        senderInput.required = true;
        senderInput.dataset.field = "sender";
        senderLabel.appendChild(senderInput);
        senderField.appendChild(senderLabel);

        const remove = element("button", "Remove", "wallet-behavior-remove");
        remove.type = "button";
        remove.setAttribute("aria-label", "Remove transaction sample");
        remove.addEventListener("click", function () {
            row.remove();
            if (!rows.children.length) addRow();
            updateCount();
            invalidateReport();
        });

        row.append(hashField, senderField, remove);
        rows.appendChild(row);
        updateCount();
    }

    function setText(id, value) {
        document.getElementById(id).textContent =
            value === undefined || value === null ? "--" : String(value);
    }

    function renderMap(containerId, values, emptyText) {
        const container = document.getElementById(containerId);
        container.replaceChildren();

        const entries = Object.entries(values || {});

        if (!entries.length) {
            container.appendChild(element("p", emptyText, "near-investigator-empty"));
            return;
        }

        entries.forEach(([key, value]) => {
            const card = element("div", null, "wallet-behavior-list-item");
            card.append(
                element("span", key.replaceAll("_", " ")),
                element("strong", value)
            );
            container.appendChild(card);
        });
    }

    function renderFindings(findings) {
        const container = document.getElementById("wallet-behavior-findings");
        container.replaceChildren();

        if (!Array.isArray(findings) || !findings.length) {
            container.appendChild(
                element("p", "No weighted behavioural findings were identified in the supplied samples.", "near-investigator-empty")
            );
            return;
        }

        findings.forEach((finding) => {
            const card = element("article", null, "near-investigator-finding");
            const heading = element("div", null, "near-investigator-finding-heading");
            const title = element("h5", finding.title || finding.finding_id || "Finding");
            const badge = element(
                "span",
                finding.severity || "INFO",
                "near-investigator-severity"
            );

            heading.append(title, badge);
            card.appendChild(heading);

            card.appendChild(
                element("p", "Indicator weight: " + (finding.weight ?? 0))
            );

            if (finding.transaction_hash) {
                card.appendChild(
                    element("small", "Transaction: " + finding.transaction_hash)
                );
            }

            if (Array.isArray(finding.transaction_hashes)) {
                card.appendChild(
                    element("small", "Related samples: " + finding.transaction_hashes.length)
                );
            }

            if (finding.evidence) {
                const details = element("details", null, "near-investigator-evidence");
                details.appendChild(element("summary", "View evidence"));
                details.appendChild(
                    element("pre", JSON.stringify(finding.evidence, null, 2))
                );
                card.appendChild(details);
            }

            container.appendChild(card);
        });
    }

    function renderReport(data) {
        const assessment = data.behavioural_assessment || {};
        const activity = data.activity_profile || {};
        const receipts = activity.receipt_summary || {};

        setText("wallet-behavior-score", assessment.risk_score ?? 0);
        setText("wallet-behavior-risk", assessment.risk_level);
        setText("wallet-behavior-confidence", data.confidence);
        setText("wallet-behavior-transactions", data.transaction_count);
        setText("wallet-behavior-sample-status", data.sample_status);
        setText(
            "wallet-behavior-completeness",
            data.investigation_complete ? "Complete" : "Limited"
        );
        setText("wallet-behavior-verdict", data.threat_verdict);
        setText("wallet-behavior-counterparty-count", activity.unique_counterparties ?? 0);
        setText("wallet-behavior-high-impact", activity.high_impact_findings ?? 0);
        setText("wallet-behavior-incomplete", data.incomplete_transaction_count ?? 0);
        setText("wallet-behavior-indicators", assessment.anomaly_count ?? 0);

        setText("wallet-behavior-receipts-total", receipts.total ?? 0);
        setText("wallet-behavior-receipts-success", receipts.successful ?? 0);
        setText("wallet-behavior-receipts-failed", receipts.failed ?? 0);
        setText("wallet-behavior-receipts-unresolved", receipts.unresolved ?? 0);

        const counterparties = document.getElementById("wallet-behavior-counterparties");
        counterparties.replaceChildren();

        const accounts = Object.entries(activity.counterparty_interactions || {});
        if (!accounts.length) {
            counterparties.appendChild(
                element("p", "No other involved accounts identified.", "near-investigator-empty")
            );
        } else {
            accounts.forEach(([account, count]) => {
                const badge = element(
                    "span",
                    account + " · " + count + " interaction(s)",
                    "near-investigator-account"
                );
                counterparties.appendChild(badge);
            });
        }

        renderMap(
            "wallet-behavior-contract-actions",
            activity.contract_action_counts,
            "No contract actions identified in the supplied samples."
        );

        renderFindings(assessment.findings);

        const limitations = document.getElementById("wallet-behavior-limitations");
        limitations.replaceChildren();

        (data.scope_limitations || []).forEach((item) => {
            limitations.appendChild(element("li", item));
        });

        if (!limitations.children.length) {
            limitations.appendChild(element("li", "No scope limitation details returned."));
        }

        results.hidden = false;
    }

    accountInput.addEventListener("input", function () {
        const currentAccountId = accountInput.value.trim();

        rows.querySelectorAll('[data-field="sender"]').forEach((sender) => {
            if (
                sender.dataset.autoPopulated === "true" &&
                sender.dataset.sourceAccountId !== undefined
            ) {
                sender.value = currentAccountId;
                sender.dataset.sourceAccountId = currentAccountId;
            }
        });

        previousAccountId = currentAccountId;
        invalidateReport();
    });
    form.addEventListener("input", invalidateReport);
    form.addEventListener("change", invalidateReport);

    addButton.onclick = function (event) {
        event.preventDefault();
        event.stopPropagation();

        try {
            addRow();
            invalidateReport();
        } catch (error) {
            console.error("Add Transaction failed:", error);
            message.textContent = "Unable to add a transaction row. Check the browser console.";
        }
    };

    addButton.disabled = false;

    // WALLET BEHAVIOUR SAVED INVESTIGATION HISTORY

    const historyList = document.getElementById("wallet-history-list");
    const historyMessage = document.getElementById("wallet-history-message");
    const historyRefresh = document.getElementById("wallet-history-refresh");
    const historyFirst = document.getElementById("wallet-history-first");
    const historySecond = document.getElementById("wallet-history-second");
    const historyCompare = document.getElementById("wallet-history-compare");
    const historyComparison = document.getElementById("wallet-history-comparison");
    const networkInput = document.getElementById("wallet-behavior-network");

    let savedHistory = [];

    function historyNode(tag, value, className) {
        const node = document.createElement(tag);
        if (value !== undefined && value !== null) {
            node.textContent = String(value);
        }
        if (className) node.className = className;
        return node;
    }

    function updateCompareButton() {
        historyCompare.disabled = !(
            historyFirst.value &&
            historySecond.value &&
            historyFirst.value !== historySecond.value
        );
    }

    function formatHistoryDate(timestamp) {
        const date = new Date(Number(timestamp) * 1000);
        if (Number.isNaN(date.getTime())) return "Date unavailable";
        return date.toLocaleString();
    }

    async function loadWalletBehaviorHistory() {
        const accountId = accountInput.value.trim();
        const network = networkInput.value;

        historyComparison.hidden = true;
        historyComparison.replaceChildren();

        if (!accountId) {
            historyMessage.textContent = "Enter a wallet account to load saved investigations.";
            historyList.replaceChildren(
                historyNode("p", "No wallet account selected.", "near-investigator-empty")
            );
            return;
        }

        historyMessage.textContent = "Loading saved investigations...";
        historyRefresh.disabled = true;

        try {
            const response = await fetch(
                `/near/accounts/${encodeURIComponent(accountId)}/behavior/history?network=${encodeURIComponent(network)}&limit=50`
            );

            const raw = await response.text();
            let payload;

            try {
                payload = JSON.parse(raw);
            } catch {
                throw new Error("The history API returned an invalid response.");
            }

            if (!response.ok) {
                throw new Error(payload.detail || "Unable to load investigation history.");
            }

            savedHistory = Array.isArray(payload.history) ? payload.history : [];
            historyList.replaceChildren();

            historyFirst.replaceChildren(
                historyNode("option", "Select a report")
            );
            historySecond.replaceChildren(
                historyNode("option", "Select a report")
            );

            if (!savedHistory.length) {
                historyList.appendChild(
                    historyNode(
                        "p",
                        "No saved investigations found for this wallet and network.",
                        "near-investigator-empty"
                    )
                );
            }

            savedHistory.forEach((record) => {
                const card = historyNode("article", null, "wallet-history-card");
                const details = historyNode("div", null, "wallet-history-card-details");

                details.append(
                    historyNode("strong", `Report #${record.id}`),
                    historyNode("span", formatHistoryDate(record.created_at)),
                    historyNode(
                        "span",
                        `Risk: ${record.risk_score}/100 ? ${record.risk_level}`
                    ),
                    historyNode(
                        "span",
                        `${record.transaction_count} supplied transaction(s)`
                    )
                );

                const viewButton = historyNode("button", "View Report", "wallet-behavior-secondary");
                viewButton.type = "button";
                viewButton.addEventListener("click", () => viewWalletBehaviorReport(record.id));

                card.append(details, viewButton);
                historyList.appendChild(card);

                const label = `#${record.id} ? ${record.risk_level} (${record.risk_score}/100) ? ${formatHistoryDate(record.created_at)}`;

                const firstOption = historyNode("option", label);
                firstOption.value = String(record.id);
                historyFirst.appendChild(firstOption);

                const secondOption = historyNode("option", label);
                secondOption.value = String(record.id);
                historySecond.appendChild(secondOption);
            });

            historyMessage.textContent =
                `${savedHistory.length} saved investigation(s) ? ${accountId} ? ${network}`;

            updateCompareButton();

        } catch (error) {
            historyMessage.textContent = error.message || "Unable to load history.";
            historyList.replaceChildren(
                historyNode("p", historyMessage.textContent, "near-investigator-empty")
            );
        } finally {
            historyRefresh.disabled = false;
        }
    }

    async function viewWalletBehaviorReport(reportId) {
        historyMessage.textContent = `Loading report #${reportId}...`;

        try {
            const response = await fetch(
                `/near/behavior/report/${encodeURIComponent(reportId)}`
            );

            const raw = await response.text();
            let payload;

            try {
                payload = JSON.parse(raw);
            } catch {
                throw new Error("The report API returned an invalid response.");
            }

            if (!response.ok) {
                throw new Error(payload.detail || "Unable to retrieve this report.");
            }

            if (!payload.record || !payload.record.report) {
                throw new Error("The saved report is incomplete.");
            }

            renderReport(payload.record.report);
            results.scrollIntoView({ behavior: "smooth", block: "start" });
            historyMessage.textContent = `Displaying saved report #${reportId}.`;

        } catch (error) {
            historyMessage.textContent = error.message || "Unable to open saved report.";
        }
    }

    async function compareWalletBehaviorHistory() {
        const firstId = historyFirst.value;
        const secondId = historySecond.value;

        if (!firstId || !secondId || firstId === secondId) {
            historyMessage.textContent = "Select two different reports to compare.";
            return;
        }

        historyCompare.disabled = true;
        historyMessage.textContent = "Comparing saved investigations...";

        try {
            const query = new URLSearchParams({
                first_id: firstId,
                second_id: secondId
            });

            const response = await fetch(
                `/near/behavior/history/compare?${query.toString()}`
            );

            const raw = await response.text();
            let payload;

            try {
                payload = JSON.parse(raw);
            } catch {
                throw new Error("The comparison API returned an invalid response.");
            }

            if (!response.ok) {
                throw new Error(payload.detail || "Unable to compare these reports.");
            }

            const older = payload.older;
            const newer = payload.newer;
            const changes = payload.changes;

            historyComparison.replaceChildren();

            historyComparison.append(
                historyNode("h4", "Investigation Comparison"),
                historyNode("p", `${payload.account_id} | ${payload.network}`),
                historyNode(
                    "p",
                    `First selected report: #${older.id} | ${older.risk_level} | ${older.risk_score}/100`
                ),
                historyNode(
                    "p",
                    `Second selected report: #${newer.id} | ${newer.risk_level} | ${newer.risk_score}/100`
                ),
                historyNode(
                    "p",
                    `First report threat verdict: ${older.threat_verdict || "NOT_DETERMINED"}`
                ),
                historyNode(
                    "p",
                    `Second report threat verdict: ${newer.threat_verdict || "NOT_DETERMINED"}`
                ),
                historyNode(
                    "p",
                    `Threat verdict changed: ${changes.threat_verdict_changed ? "Yes" : "No"}`
                ),
                historyNode(
                    "strong",
                    `Risk score change: ${changes.risk_score > 0 ? "+" : ""}${changes.risk_score}`
                ),
                historyNode(
                    "p",
                    `Transaction sample count change: ${changes.transaction_count > 0 ? "+" : ""}${changes.transaction_count}`
                ),
                historyNode(
                    "p",
                    `Risk level changed: ${changes.risk_level_changed ? "Yes" : "No"}`
                ),
                historyNode("p", payload.notice || "", "wallet-history-footnote")
            );

            historyComparison.hidden = false;
            historyMessage.textContent = "Comparison completed.";

        } catch (error) {
            historyMessage.textContent = error.message || "Comparison failed.";
            historyComparison.hidden = true;
        } finally {
            updateCompareButton();
        }
    }

    historyRefresh.addEventListener("click", loadWalletBehaviorHistory);
    historyCompare.addEventListener("click", compareWalletBehaviorHistory);
    historyFirst.addEventListener("change", updateCompareButton);
    historySecond.addEventListener("change", updateCompareButton);

    accountInput.addEventListener("change", loadWalletBehaviorHistory);
    networkInput.addEventListener("change", loadWalletBehaviorHistory);




    form.addEventListener("submit", async function (event) {
        event.preventDefault();

        const accountId = document.getElementById("wallet-behavior-account").value.trim();
        const network = document.getElementById("wallet-behavior-network").value;

        const transactionRows = Array.from(
            rows.querySelectorAll(".wallet-behavior-row")
        );

        const transactions = transactionRows.map((row) => ({
            transaction_hash: row.querySelector('[data-field="hash"]').value.trim(),
            sender_account_id: row.querySelector('[data-field="sender"]').value.trim()
        }));

        if (!accountId) {
            message.textContent = "Enter the wallet account ID.";
            return;
        }

        if (!transactions.length || transactions.some(
            (item) => !item.transaction_hash || !item.sender_account_id
        )) {
            message.textContent = "Complete every transaction hash and sender account field.";
            return;
        }

        if (transactions.length > MAX_SAMPLES) {
            message.textContent = "A maximum of 20 transaction samples is allowed.";
            return;
        }

        const hashes = transactions.map((item) => item.transaction_hash);
        if (new Set(hashes).size !== hashes.length) {
            message.textContent = "Duplicate transaction hashes are not allowed.";
            return;
        }

        submitButton.disabled = true;
        submitButton.textContent = "Investigating...";
        addButton.disabled = true;
        results.hidden = true;

        message.textContent = "Retrieving finalized transactions and building the wallet behaviour profile...";
        setStatus("Investigation in progress", "is-loading");

        try {
            const endpoint =
                "/near/accounts/" + encodeURIComponent(accountId) +
                "/behavior?network=" + encodeURIComponent(network);

            const response = await fetch(endpoint, {
                method: "POST",
                cache: "no-store",
                credentials: "same-origin",
                headers: {
                    "Accept": "application/json",
                    "Content-Type": "application/json",
                    "X-CSRF-Token": csrfToken()
                },
                body: JSON.stringify({ transactions })
            });

            const responseText = await response.text();
            let payload = {};

            try {
                payload = responseText ? JSON.parse(responseText) : {};
            } catch {
                throw new Error("The server returned an unreadable response. Please try again.");
            }

            if (!response.ok) {
                throw new Error(
                    (typeof payload.detail === "string" ? payload.detail : null) ||
                    "Wallet behaviour investigation failed."
                );
            }

            if (
                payload.analysis_type !== "deterministic_wallet_behavior_analysis" ||
                !payload.behavioural_assessment ||
                !payload.activity_profile
            ) {
                throw new Error("The API returned an unexpected wallet analysis response.");
            }

            renderReport(payload);

            await loadWalletBehaviorHistory();

            message.textContent =
                "Wallet behaviour investigation completed using supplied finalized NEAR transactions.";

            setStatus("Investigation complete", "is-live");

        } catch (error) {
            console.error("Wallet behaviour investigation failed:", error);
            message.textContent = error.message || "Unable to investigate this wallet.";
            setStatus("Investigation failed", "is-error");

        } finally {
            submitButton.disabled = false;
            submitButton.textContent = "Investigate Wallet Behaviour";
            updateCount();
        }
    });

    addRow();
})();



// ==========================================

// ==================================================
// AG V10 COMMAND CENTRE DATA BRIDGE
// Uses existing read-only health and history APIs.
// Does not replace transaction or approval logic.
// ==================================================

(function () {
    const healthText = document.getElementById("agSocHealthText");
    const healthDot = document.getElementById("agSocHealthDot");
    const systemMetric = document.getElementById("agSocSystemMetric");
    const systemDetail = document.getElementById("agSocSystemDetail");
    const assessmentMetric = document.getElementById("agSocAssessmentMetric");
    const riskMetric = document.getElementById("agSocRiskMetric");
    const eventList = document.getElementById("agSocRecentEvents");
    const updated = document.getElementById("agSocUpdated");

    if (!healthText || !eventList) return;

    function setText(element, value) {
        if (element) element.textContent = String(value);
    }

    async function refreshSocHealth() {
        try {
            const response = await fetch("/health", {
                method: "GET",
                cache: "no-store"
            });

            const data = await response.json();

            if (!response.ok || data.status !== "healthy") {
                throw new Error("Backend health check unsuccessful");
            }

            setText(healthText, "Backend operational");
            setText(systemMetric, "ONLINE");
            setText(systemDetail, "Health endpoint reports healthy.");

            healthDot.classList.remove("is-offline");
            healthDot.classList.add("is-online");

        } catch (error) {
            setText(healthText, "Backend unavailable");
            setText(systemMetric, "OFFLINE");
            setText(systemDetail, "Health check could not confirm availability.");

            healthDot.classList.remove("is-online");
            healthDot.classList.add("is-offline");
        }
    }

    async function refreshSocHistory() {
        try {
            const response = await fetch(
                "/transactions/history?limit=8",
                {
                    method: "GET",
                    cache: "no-store"
                }
            );

            const data = await response.json();

            if (!response.ok) {
                throw new Error(
                    data.detail || "Transaction history unavailable."
                );
            }

            const transactions = Array.isArray(data.transactions)
                ? data.transactions
                : [];

            setText(assessmentMetric, transactions.length);

            const highRisk = transactions.filter(transaction =>
                Number(transaction.risk_score) >= 70
            ).length;

            setText(riskMetric, highRisk);

            eventList.replaceChildren();

            if (!transactions.length) {
                const empty = document.createElement("div");
                empty.className = "ag-soc-empty";
                empty.textContent =
                    "No transaction assessments have been recorded yet.";
                eventList.appendChild(empty);
            }

            transactions.forEach(transaction => {
                const item = document.createElement("div");
                item.className = "ag-soc-event";

                const details = document.createElement("div");

                const title = document.createElement("strong");
                title.textContent =
                    transaction.transaction_id || "Transaction assessment";

                const meta = document.createElement("small");
                meta.textContent =
                    String(transaction.network || "Unknown network").toUpperCase()
                    + " · "
                    + String(transaction.decision || "Assessment recorded")
                    + " · "
                    + String(transaction.execution_status || "Status unavailable")
                        .replaceAll("_", " ");

                const risk = document.createElement("span");
                risk.className = "ag-soc-risk";

                const score = Number(transaction.risk_score);

                risk.textContent = Number.isFinite(score)
                    ? "RISK " + score + "/100"
                    : "RISK N/A";

                if (score >= 70) {
                    risk.classList.add("is-high");
                } else if (score >= 40) {
                    risk.classList.add("is-medium");
                }

                details.append(title, meta);
                item.append(details, risk);
                eventList.appendChild(item);
            });

            setText(
                updated,
                "Updated " + new Date().toLocaleTimeString()
            );

        } catch (error) {
            eventList.replaceChildren();

            const message = document.createElement("div");
            message.className = "ag-soc-empty";
            message.textContent =
                "Security history unavailable. Open Security History to investigate.";

            eventList.appendChild(message);

            setText(assessmentMetric, "N/A");
            setText(riskMetric, "N/A");
        }
    }

    function refreshSoc() {
        if (document.hidden) return;
        refreshSocHealth();
        refreshSocHistory();
    }

    refreshSoc();

    window.setInterval(refreshSoc, 60000);

    document.addEventListener("visibilitychange", () => {
        if (!document.hidden) refreshSoc();
    });

})();

// AGENTGUARDAI V8.1 — DESKTOP SIDEBAR COLLAPSE
// ==========================================
(function () {
    const sidebar = document.getElementById("mainSidebar");
    if (!sidebar) return;

    const brand = sidebar.querySelector(".brand");
    if (!brand) return;

    const collapseButton = document.createElement("button");
    collapseButton.type = "button";
    collapseButton.className = "ag-sidebar-collapse";
    collapseButton.id = "agSidebarCollapse";
    collapseButton.setAttribute("aria-label", "Collapse navigation");
    collapseButton.setAttribute("title", "Collapse navigation");
    collapseButton.textContent = "«";
    brand.appendChild(collapseButton);

    const applySidebarState = collapsed => {
        document.body.classList.toggle("ag-sidebar-collapsed", collapsed);
        collapseButton.textContent = collapsed ? "»" : "«";
        collapseButton.setAttribute(
            "aria-label",
            collapsed ? "Expand navigation" : "Collapse navigation"
        );
        collapseButton.title = collapsed
            ? "Expand navigation"
            : "Collapse navigation";

        if (collapsed) {
            sidebar.querySelectorAll("details.nav-group").forEach(group => {
                group.open = true;
            });
        }
    };

    const savedState = localStorage.getItem("agSidebarCollapsed") === "true";
    applySidebarState(savedState);

    collapseButton.addEventListener("click", () => {
        const collapsed = !document.body.classList.contains("ag-sidebar-collapsed");
        localStorage.setItem("agSidebarCollapsed", String(collapsed));
        applySidebarState(collapsed);
    });

    sidebar.querySelectorAll(".nav-group a").forEach(link => {
        const label = link.textContent.trim().replace(/\s+/g, " ");
        link.dataset.tooltip = label;
        link.title = label;
    });
})();


// ==========================================
// AGENTGUARDAI V8.1 — TRANSACTION WIZARD
// ==========================================
(function () {
    const form = document.getElementById("transaction-form");
    if (!form || form.dataset.wizardReady === "true") return;

    const grid = form.querySelector(".ag-tx-form-grid");
    const security = form.querySelector(".ag-tx-security-options");
    const submitArea = form.querySelector(".ag-tx-submit-area");

    if (!grid || !security || !submitArea) return;

    const fields = [
        {
            id: "network",
            title: "Choose your network",
            description: "Select the blockchain where the transaction is intended to occur."
        },
        {
            id: "transaction_id",
            title: "Transaction reference",
            description: "Give this proposed transaction a reference for identification."
        },
        {
            id: "amount",
            title: "Transaction amount",
            description: "Enter the amount associated with the proposed transaction."
        },
        {
            id: "recipient_address",
            title: "Recipient address",
            description: "Enter the destination wallet or contract address."
        }
    ];

    const wizard = document.createElement("div");
    wizard.className = "ag-tx-wizard";

    const progress = document.createElement("div");
    progress.className = "ag-tx-wizard-progress";
    progress.setAttribute("aria-label", "Transaction inspection progress");

    const progressSegments = fields.concat([{ id: "security" }]).map(() => {
        const segment = document.createElement("span");
        progress.appendChild(segment);
        return segment;
    });

    const heading = document.createElement("div");
    heading.className = "ag-tx-wizard-heading";

    const stepLabel = document.createElement("span");
    stepLabel.className = "ag-tx-step";

    const title = document.createElement("h3");
    const description = document.createElement("p");

    heading.append(stepLabel, title, description);
    wizard.append(progress, heading);

    const steps = [];

    function makeStep(field, index) {
        const original = document.getElementById(field.id);
        const group = original?.closest(".form-group");

        if (!group) return;

        const step = document.createElement("div");
        step.className = "ag-tx-wizard-step";
        step.appendChild(group);
        wizard.appendChild(step);

        steps.push({
            element: step,
            title: field.title,
            description: field.description,
            validate: () => original.reportValidity()
        });
    }

    fields.forEach(makeStep);

    const securityStep = document.createElement("div");
    securityStep.className = "ag-tx-wizard-step";
    securityStep.appendChild(security);
    securityStep.appendChild(submitArea);
    wizard.appendChild(securityStep);

    steps.push({
        element: securityStep,
        title: "Security context",
        description: "Tell AgentGuardAI what is known about this transaction."
    });

    const controls = document.createElement("div");
    controls.className = "ag-tx-wizard-controls";

    const back = document.createElement("button");
    back.type = "button";
    back.className = "ag-wizard-back";
    back.textContent = "← Back";

    const next = document.createElement("button");
    next.type = "button";
    next.className = "ag-wizard-next";
    next.textContent = "Continue →";

    controls.append(back, next);
    wizard.appendChild(controls);

    grid.replaceWith(wizard);

    let currentStep = 0;

    function renderStep() {
        steps.forEach((step, index) => {
            step.element.hidden = index !== currentStep;
        });

        progressSegments.forEach((segment, index) => {
            segment.classList.toggle("is-complete", index <= currentStep);
        });

        stepLabel.textContent =
            `STEP ${String(currentStep + 1).padStart(2, "0")} / ${steps.length}`;

        title.textContent = steps[currentStep].title;
        description.textContent = steps[currentStep].description;

        back.disabled = currentStep === 0;

        next.textContent = currentStep === steps.length - 1
            ? "Ready to inspect"
            : "Continue →";

        if (currentStep === steps.length - 1) {
            next.hidden = true;
        } else {
            next.hidden = false;
        }
    }

    next.addEventListener("click", () => {
        if (!steps[currentStep].validate?.()) return;

        if (currentStep < steps.length - 1) {
            currentStep++;
            renderStep();
        }
    });

    back.addEventListener("click", () => {
        if (currentStep > 0) {
            currentStep--;
            renderStep();
        }
    });

    form.dataset.wizardReady = "true";
    renderStep();
})();


// AGENTGUARD V8.3.2 ACCOUNT STEP WIZARD
(() => {
    function initAccountStepWizard() {
        const section = document.querySelector(".account-settings-section");
        if (!section || section.dataset.stepWizardReady === "true") return;

        const layout = section.querySelector(".auth-layout");
        const steps = [
            document.getElementById("account-access"),
            document.getElementById("email-verification"),
            document.getElementById("approval-key-management")
        ];

        if (!layout || steps.some(step => !step || !layout.contains(step))) return;

        const wizard = document.createElement("div");
        wizard.className = "ag-account-wizard";
        wizard.innerHTML = `
            <div class="ag-wizard-progress">
                <div class="ag-wizard-progress-label">
                    <span id="agWizardStepLabel">STEP 1 OF 3</span>
                    <span id="agWizardStepName">Account Access</span>
                </div>
                <div class="ag-wizard-progress-track">
                    <div id="agWizardProgressFill"></div>
                </div>
                <div class="ag-wizard-step-dots" aria-label="Account setup progress">
                    <span class="active">1</span>
                    <span>2</span>
                    <span>3</span>
                </div>
            </div>
            <div class="ag-wizard-navigation">
                <button type="button" id="agWizardBack" disabled>Back</button>
                <button type="button" id="agWizardNext">Continue</button>
            </div>
        `;

        layout.parentNode.insertBefore(wizard, layout);

        let currentStep = 0;
        const names = [
            "Account Access",
            "Email Verification",
            "Personal Approval Key"
        ];

        const backButton = wizard.querySelector("#agWizardBack");
        const nextButton = wizard.querySelector("#agWizardNext");
        const stepLabel = wizard.querySelector("#agWizardStepLabel");
        const stepName = wizard.querySelector("#agWizardStepName");
        const progressFill = wizard.querySelector("#agWizardProgressFill");
        const dots = Array.from(wizard.querySelectorAll(".ag-wizard-step-dots span"));

        function showStep(index) {
            currentStep = Math.max(0, Math.min(index, steps.length - 1));

            steps.forEach((step, i) => {
                step.classList.toggle("ag-account-step-active", i === currentStep);
                step.setAttribute("aria-hidden", i === currentStep ? "false" : "true");
            });

            layout.classList.add("ag-account-wizard-ready");

            stepLabel.textContent = `STEP ${currentStep + 1} OF 3`;
            stepName.textContent = names[currentStep];
            progressFill.style.width = `${((currentStep + 1) / 3) * 100}%`;

            dots.forEach((dot, i) => {
                dot.classList.toggle("active", i === currentStep);
                dot.classList.toggle("completed", i < currentStep);
            });

            backButton.disabled = currentStep === 0;
            nextButton.textContent = currentStep === 2 ? "Completed" : "Continue";
            nextButton.disabled = currentStep === 2;
        }

        // AGENTGUARD V8.3.4 RELIABLE ACCOUNT WIZARD
        const completed = [false, false, false];

        function updateWizardControls() {
            nextButton.disabled =
                currentStep >= 2 || !completed[currentStep];

            nextButton.textContent =
                currentStep === 2 ? "Final Step" : "Continue";

            backButton.disabled = currentStep === 0;

            dots.forEach((dot, index) => {
                dot.classList.toggle("completed", completed[index]);
            });
        }

        function completeWizardStep(index) {
            if (index < 0 || index > 2) return;

            for (let i = 0; i < index; i++) {
                if (!completed[i]) return;
            }

            completed[index] = true;
            updateWizardControls();
        }

        window.agentGuardAccountWizard = {
            completeStep: completeWizardStep
        };

        const originalShowStep = showStep;
        showStep = function(index) {
            originalShowStep(index);
            updateWizardControls();
        };

        backButton.addEventListener("click", () => {
            if (currentStep > 0) showStep(currentStep - 1);
        });

        nextButton.addEventListener("click", () => {
            if (currentStep >= 2) return;
            if (!completed[currentStep]) {
                updateWizardControls();
                return;
            }
            showStep(currentStep + 1);
        });

        section.dataset.stepWizardReady = "true";
        showStep(0);
    }

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", initAccountStepWizard);
    } else {
        initAccountStepWizard();
    }
})();


// AGENTGUARD V8.3.4 RELIABLE ACCOUNT WIZARD



/* AG V10 WORKSPACE NAVIGATION AND COLLAPSE */
(() => {
  "use strict";

  const WORKSPACE_CLASS = "ag-v10-workspace-inactive";
  const COLLAPSE_MARKER = "data-ag-v10-collapse";
  const sectionIds = [
    "dashboard", "transaction", "public-progress", "intelligence",
    "near-market-dashboard", "history", "approvals",
    "developer-platform", "account-settings", "chain-shield", "sentinel"
  ];
  const nestedIds = [
    "near-network", "near-transaction-investigator", "near-wallet-behavior",
    "wallet-behavior-history", "access-keys", "multi-account",
    "developer-usage", "developer-analytics", "developer-key-management",
    "developer-sdk", "developer-api-reference"
  ];
  const allManagedIds = [...sectionIds, ...nestedIds, "results"];
  const byId = id => document.getElementById(id);

  function selectedTarget() {
    return (window.location.hash || "#dashboard").slice(1);
  }

  function workspaceFor(target) {
    if (["near-network", "near-transaction-investigator", "near-wallet-behavior",
         "wallet-behavior-history", "access-keys", "multi-account"].includes(target)) {
      return "intelligence";
    }
    if (["developer-usage", "developer-analytics", "developer-key-management",
         "developer-sdk", "developer-api-reference"].includes(target)) {
      return "developer-platform";
    }
    if (target === "results") return "transaction";
    return sectionIds.includes(target) ? target : "dashboard";
  }

  function setVisible(el, visible) {
    if (!el) return;
    el.classList.toggle(WORKSPACE_CLASS, !visible);
    el.setAttribute("aria-hidden", visible ? "false" : "true");
  }

  function applyWorkspace() {
    const target = selectedTarget();
    const workspace = workspaceFor(target);

    sectionIds.forEach(id => setVisible(byId(id), id === workspace));

    // Keep assessment results inside the transaction workspace without overriding
    // the application's own .hidden state or forcing results to appear.
    const results = byId("results");
    if (results) {
      results.classList.toggle(WORKSPACE_CLASS, workspace !== "transaction");
      if (workspace === "transaction" && target === "results" && !results.classList.contains("hidden")) {
        results.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    }

    // In the NEAR intelligence workspace, show only the requested nested module.
    if (workspace === "intelligence") {
      const nested = ["near-network", "near-transaction-investigator", "near-wallet-behavior",
                      "wallet-behavior-history", "access-keys", "multi-account"];
      nested.forEach(id => {
        const el = byId(id);
        if (!el) return;
        const isSubmodule = id !== "near-network";
        if (isSubmodule) setVisible(el, id === target);
        else setVisible(el, target === "intelligence" || target === "near-network");
      });
      // Shared network overview and coverage remain available for the parent view.
      const intelligence = byId("intelligence");
      if (intelligence && target === "intelligence") {
        nested.forEach(id => setVisible(byId(id), true));
      }
    }

    // Developer subsections are independently addressable within one workspace.
    if (workspace === "developer-platform" && target !== "developer-platform") {
      ["developer-usage", "developer-analytics", "developer-key-management",
       "developer-sdk", "developer-api-reference"].forEach(id => {
        const el = byId(id);
        if (el) setVisible(el, id === target);
      });
    } else if (workspace === "developer-platform") {
      ["developer-usage", "developer-analytics", "developer-key-management",
       "developer-sdk", "developer-api-reference"].forEach(id => setVisible(byId(id), true));
    }

    // Keep sidebar's existing active-state code in charge; only scroll after layout.
    requestAnimationFrame(() => {
      const targetEl = byId(target);
      if (targetEl && target !== workspace && !targetEl.classList.contains(WORKSPACE_CLASS)) {
        targetEl.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    });
  }

  function addCollapseControl(section, label) {
    if (!section || section.hasAttribute(COLLAPSE_MARKER)) return;
    const directChildren = Array.from(section.children);
    if (directChildren.length < 2) return;

    const heading = directChildren.find(child =>
      child.matches(".ag-soc-heading,.ag-tx-heading,.ag-progress-heading,.section-heading,.panel-heading,.near-network-heading,.wallet-history-heading,.developer-card-heading,.ag-module-intro")
    ) || directChildren[0];

    const body = document.createElement("div");
    body.className = "ag-v10-collapsible-body";
    body.dataset.agV10Body = "true";

    // Move, don't clone: existing event listeners and element IDs remain intact.
    const childrenToWrap = Array.from(section.children).filter(child => child !== heading);
    if (!childrenToWrap.length) return;
    childrenToWrap.forEach(child => body.appendChild(child));

    const control = document.createElement("button");
    control.type = "button";
    control.className = "ag-v10-collapse-toggle";
    control.setAttribute("aria-expanded", "true");
    control.innerHTML = '<span class="ag-v10-collapse-icon" aria-hidden="true">−</span><span>Collapse contents</span>';
    control.addEventListener("click", () => {
      const expanded = control.getAttribute("aria-expanded") === "true";
      control.setAttribute("aria-expanded", expanded ? "false" : "true");
      body.hidden = expanded;
      control.querySelector("span:last-child").textContent = expanded ? "Expand contents" : "Collapse contents";
      control.querySelector(".ag-v10-collapse-icon").textContent = expanded ? "+" : "−";
    });

    heading.appendChild(control);
    section.appendChild(body);
    section.setAttribute(COLLAPSE_MARKER, "true");
  }

  function installCollapseControls() {
    const collapsibleIds = [
      "dashboard", "transaction", "results", "public-progress", "intelligence",
      "near-network", "near-transaction-investigator", "near-wallet-behavior",
      "wallet-behavior-history", "access-keys", "multi-account",
      "near-market-dashboard", "history", "approvals", "developer-platform",
      "developer-usage", "developer-analytics", "developer-key-management",
      "developer-sdk", "developer-api-reference", "account-settings"
    ];
    collapsibleIds.forEach(id => addCollapseControl(byId(id), id.replace(/-/g, " ")));
  }

  // Sidebar anchors retain their original targets and existing active-link behaviour.
  document.addEventListener("click", event => {
    const anchor = event.target.closest('#mainSidebar nav a[href^="#"]');
    if (!anchor) return;
    const target = anchor.getAttribute("href").slice(1);
    if (!allManagedIds.includes(target) && !sectionIds.includes(target) && !nestedIds.includes(target)) return;
    event.preventDefault();
    if (window.location.hash !== `#${target}`) history.pushState(null, "", `#${target}`);
    applyWorkspace();
    window.dispatchEvent(new Event("hashchange"));
  }, true);

  window.addEventListener("hashchange", applyWorkspace);
  window.addEventListener("popstate", applyWorkspace);

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => {
      installCollapseControls();
      applyWorkspace();
    }, { once: true });
  } else {
    installCollapseControls();
    applyWorkspace();
  }
})();

/* AGENTGUARDAI V11 COMMAND CENTRE NETWORK TELEMETRY */
(() => {
    "use strict";

    const dashboard = document.getElementById("dashboard");
    if (!dashboard || dashboard.querySelector("[data-ag-v11-network-panel]")) return;

    const escapeText = value => String(value ?? "—");
    const make = (tag, className, value) => {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (value !== undefined) node.textContent = value;
        return node;
    };

    const panel = make("section", "ag-v11-network-panel");
    panel.dataset.agV11NetworkPanel = "true";
    panel.setAttribute("aria-labelledby", "agV11NetworkTitle");

    const header = make("div", "ag-v11-network-header");
    const headingGroup = make("div", "ag-v11-network-heading-group");
    headingGroup.append(
        make("span", "ag-command-eyebrow", "NETWORK INTELLIGENCE / LIVE READ-ONLY SIGNAL"),
        make("h3", "", "Network operations")
    );
    const refresh = make("button", "ag-v11-refresh", "Refresh signals");
    refresh.type = "button";
    refresh.setAttribute("aria-label", "Refresh network intelligence signals");
    header.append(headingGroup, refresh);

    const grid = make("div", "ag-v11-network-grid");

    const near = make("article", "ag-v11-network-card ag-v11-near");
    const nearTop = make("div", "ag-v11-network-card-top");
    const nearName = make("div", "ag-v11-network-name");
    nearName.append(make("span", "ag-v11-network-symbol", "N"));
    const nearTitle = make("div", "");
    nearTitle.append(make("strong", "", "NEAR Protocol"), make("small", "", "MAINNET · FINALIZED BLOCK"));
    nearName.append(nearTitle);
    const nearState = make("span", "ag-v11-state is-checking", "CONNECTING");
    nearState.id = "agV11NearState";
    nearTop.append(nearName, nearState);

    const nearMetrics = make("div", "ag-v11-near-metrics");
    const blockMetric = make("div", "ag-v11-primary-metric");
    blockMetric.append(make("small", "", "LATEST FINALIZED BLOCK"), make("strong", "", "—"));
    blockMetric.querySelector("strong").id = "agV11NearBlock";
    const producerMetric = make("div", "ag-v11-secondary-metric");
    producerMetric.append(make("small", "", "BLOCK PRODUCER"), make("strong", "", "Awaiting network data"));
    producerMetric.querySelector("strong").id = "agV11NearProducer";
    nearMetrics.append(blockMetric, producerMetric);

    const nearFoot = make("div", "ag-v11-network-foot");
    const shard = make("span", "", "Shard chunks: —");
    shard.id = "agV11NearShards";
    const refreshed = make("span", "", "Last update: —");
    refreshed.id = "agV11NearUpdated";
    nearFoot.append(shard, refreshed);
    near.append(nearTop, nearMetrics, nearFoot);

    const bnb = make("article", "ag-v11-network-card ag-v11-bnb ag-v7-command");
    const bnbTop = make("div", "ag-v11-network-card-top");
    const bnbName = make("div", "ag-v11-network-name");
    bnbName.append(make("span", "ag-v11-network-symbol ag-v11-bnb-symbol", "B"));

    const bnbTitle = make("div", "");
    bnbTitle.append(
        make("strong", "", "BNB Smart Chain"),
        make("small", "", "TESTNET · V7 VAULT COMMAND CENTER")
    );

    bnbName.append(bnbTitle);

    const bnbState = make("span", "ag-v11-state is-checking", "CONNECTING");
    bnbState.id = "agV7Connection";
    bnbTop.append(bnbName, bnbState);

    const bnbBody = make("div", "ag-v7-body");

    const vaultHeading = make("div", "ag-v7-vault-heading");
    vaultHeading.append(
        make("strong", "", "Personal Security Vault"),
        make("span", "ag-v7-network-label", "CHAIN ID 97")
    );

    const verificationPanel = make("section", "ag-v7-verification");
    verificationPanel.setAttribute("aria-live", "polite");

    const verificationHeader = make("div", "ag-v7-verification-header");
    const verificationTitle = make("strong", "", "DEPLOYMENT VERIFICATION");
    const verifyButton = make("button", "ag-v7-verify-button", "Verify Now");
    verifyButton.id = "agV7VerifyNow";
    verifyButton.type = "button";
    verificationHeader.append(verificationTitle, verifyButton);

    const verificationStatus = make("div", "ag-v7-verification-status", "Verification pending");
    verificationStatus.id = "agV7VerificationStatus";

    const readinessStatus = make("div", "ag-v7-readiness", "Operational readiness: checking");
    readinessStatus.id = "agV7Readiness";

    const verificationChecks = make("div", "ag-v7-verification-checks");
    verificationChecks.id = "agV7VerificationChecks";

    const verificationReasons = make("div", "ag-v7-verification-reasons");
    verificationReasons.id = "agV7VerificationReasons";

    verificationPanel.append(
        verificationHeader,
        verificationStatus,
        readinessStatus,
        verificationChecks,
        verificationReasons
    );

    const balance = make("div", "ag-v7-balance");
    balance.append(
        make("small", "", "VAULT BALANCE"),
        make("strong", "", "Loading...")
    );
    balance.querySelector("strong").id = "agV7Balance";

    const bnbMetrics = make("div", "ag-v7-metrics");

    const metricDefinitions = [
        ["TRANSACTIONS", "agV7Transactions", "—"],
        ["TRANSACTION LIMIT", "agV7TxLimit", "—"],
        ["DAILY LIMIT", "agV7DailyLimit", "—"],
        ["DAILY SPENT", "agV7DailySpent", "—"]
    ];

    metricDefinitions.forEach(([label, id, value]) => {
        const item = make("div", "ag-v7-metric");
        item.append(make("small", "", label), make("strong", "", value));
        item.querySelector("strong").id = id;
        bnbMetrics.append(item);
    });

    const allowance = make("div", "ag-v7-allowance");
    const allowanceHeading = make("div", "ag-v7-allowance-heading");
    allowanceHeading.append(
        make("span", "", "Daily allowance used"),
        make("strong", "", "—")
    );
    allowanceHeading.querySelector("strong").id = "agV7AllowanceText";

    const progressTrack = make("div", "ag-v7-progress-track");
    const progressBar = make("div", "ag-v7-progress-bar");
    progressBar.id = "agV7ProgressBar";
    progressTrack.append(progressBar);
    allowance.append(allowanceHeading, progressTrack);

    const protection = make("div", "ag-v7-protection");

    const pauseStatus = make("span", "", "Emergency pause: checking");
    pauseStatus.id = "agV7Pause";

    const recoveryStatus = make("span", "", "Recovery: checking");
    recoveryStatus.id = "agV7Recovery";

    protection.append(pauseStatus, recoveryStatus);

    const addresses = make("div", "ag-v7-addresses");
    const owner = make("p", "", "Owner: loading...");
    owner.id = "agV7Owner";

    const vaultAddress = make("p", "", "Vault: loading...");
    vaultAddress.id = "agV7VaultAddress";

    addresses.append(owner, vaultAddress);

    const explorerLinks = make("div", "ag-v7-explorer-links");

    const factoryLink = make("a", "", "View Factory on BscScan");
    factoryLink.href = "https://testnet.bscscan.com/address/0xE570FC4c90224DEd39360539d1b334bAffC9448C";
    factoryLink.target = "_blank";
    factoryLink.rel = "noopener noreferrer";

    const vaultLink = make("a", "", "View Vault on BscScan");
    vaultLink.id = "agV7Explorer";
    vaultLink.target = "_blank";
    vaultLink.rel = "noopener noreferrer";

    explorerLinks.append(factoryLink, vaultLink);

    const disclaimer = make(
        "p",
        "ag-v7-disclaimer",
        "Experimental BNB Testnet integration. Read-only monitoring; no transaction signing or execution."
    );

    bnbBody.append(
        vaultHeading,
        verificationPanel,
        balance,
        bnbMetrics,
        allowance,
        protection,
        addresses,
        explorerLinks,
        disclaimer
    );

    const bnbFoot = make("div", "ag-v11-network-foot");
    const bnbUpdated = make("span", "", "Last update: —");
    bnbUpdated.id = "agV7Updated";

    const bnbAudit = make("span", "", "Independent audit: not completed");
    bnbFoot.append(bnbUpdated, bnbAudit);

    bnb.append(bnbTop, bnbBody, bnbFoot);

    grid.append(near, bnb);
    const note = make("p", "ag-v11-network-note",
        "Network signals are read-only snapshots. A connected network option does not imply full-chain indexing, threat detection coverage or transaction execution.");
    panel.append(header, grid, note);

    const metrics = dashboard.querySelector(".ag-soc-metrics");
    if (metrics) metrics.insertAdjacentElement("afterend", panel);
    else dashboard.prepend(panel);

    const nearStateNode = document.getElementById("agV11NearState");
    const blockNode = document.getElementById("agV11NearBlock");
    const producerNode = document.getElementById("agV11NearProducer");
    const shardsNode = document.getElementById("agV11NearShards");
    const updatedNode = document.getElementById("agV11NearUpdated");
    let requestRunning = false;
    let lastGoodSnapshot = false;

    async function refreshNear() {
        if (requestRunning || document.hidden) return;
        requestRunning = true;
        nearStateNode.textContent = lastGoodSnapshot ? "REFRESHING" : "CONNECTING";
        nearStateNode.className = "ag-v11-state is-checking";
        refresh.disabled = true;
        refresh.textContent = "Refreshing…";

        try {
            const response = await fetch("/near/network-activity?network=mainnet", {
                method: "GET",
                cache: "no-store",
                headers: { "Accept": "application/json" }
            });
            const result = await response.json().catch(() => ({}));
            if (!response.ok || !result.success || !result.data) {
                throw new Error(result.detail || result.error || `Network API returned HTTP ${response.status}`);
            }

            const data = result.data;
            const required = ["block_height", "block_hash", "block_producer", "block_timestamp", "shard_chunk_count", "included_chunk_count"];
            for (const field of required) {
                if (data[field] === undefined || data[field] === null) {
                    throw new Error(`Network response missing ${field}`);
                }
            }
            const date = new Date(data.block_timestamp);
            if (Number.isNaN(date.getTime())) throw new Error("Network timestamp is invalid");

            blockNode.textContent = Number(data.block_height).toLocaleString();
            producerNode.textContent = escapeText(data.block_producer);
            producerNode.title = escapeText(data.block_producer);
            shardsNode.textContent = `Shard chunks: ${Number(data.included_chunk_count).toLocaleString()} / ${Number(data.shard_chunk_count).toLocaleString()} included`;
            updatedNode.textContent = `Updated: ${new Date().toLocaleTimeString()}`;
            nearStateNode.textContent = "LIVE · FINALIZED";
            nearStateNode.className = "ag-v11-state is-live";
            lastGoodSnapshot = true;
        } catch (error) {
            console.warn("AgentGuardAI V11 NEAR telemetry:", error);
            nearStateNode.textContent = lastGoodSnapshot ? "STALE · RETRYING" : "UNAVAILABLE";
            nearStateNode.className = "ag-v11-state is-limited";
            if (!lastGoodSnapshot) {
                blockNode.textContent = "Unavailable";
                producerNode.textContent = "No verified snapshot";
                shardsNode.textContent = "Shard data: unavailable";
                updatedNode.textContent = "No successful refresh yet";
            }
        } finally {
            requestRunning = false;
            refresh.disabled = false;
            refresh.textContent = "Refresh signals";
        }
    }

    let bnbRequestRunning = false;

    const bnbOwnerAddress = "0x5c29eF39a552AD27a841925302072503386539E8";

    async function refreshBnb() {
        if (bnbRequestRunning || document.hidden) return;

        bnbRequestRunning = true;
        const state = document.getElementById("agV7Connection");

        try {
            state.textContent = "CONNECTING";
            state.className = "ag-v11-state is-checking";

            const factoryResponse = await fetch(
                `/bnb/factory?wallet=${encodeURIComponent(bnbOwnerAddress)}`,
                { cache: "no-store", headers: { "Accept": "application/json" } }
            );

            if (!factoryResponse.ok) {
                throw new Error(`Factory API returned HTTP ${factoryResponse.status}`);
            }

            const factory = await factoryResponse.json();

            const verificationResponse = await fetch(
                `/bnb/verification?wallet=${encodeURIComponent(bnbOwnerAddress)}`,
                {
                    cache: "no-store",
                    headers: { "Accept": "application/json" }
                }
            );

            if (!verificationResponse.ok) {
                throw new Error(`Verification API returned HTTP ${verificationResponse.status}`);
            }

            const verification = await verificationResponse.json();

            if (!["VERIFIED", "FAILED", "PARTIAL"].includes(verification.verification_status)) {
                throw new Error("Unrecognized verification status.");
            }

            const verificationNode = document.getElementById("agV7VerificationStatus");
            const readinessNode = document.getElementById("agV7Readiness");
            const checksNode = document.getElementById("agV7VerificationChecks");
            const reasonsNode = document.getElementById("agV7VerificationReasons");

            verificationNode.textContent =
                `Deployment: ${verification.verification_status}`;
            verificationNode.className =
                `ag-v7-verification-status is-${verification.verification_status.toLowerCase()}`;

            readinessNode.textContent =
                `Operational readiness: ${verification.operationally_ready ? "READY" : "NOT READY"}`;
            readinessNode.className =
                `ag-v7-readiness ${verification.operationally_ready ? "is-ready" : "is-not-ready"}`;

            checksNode.replaceChildren();

            if (verification.checks && typeof verification.checks === "object") {
                Object.entries(verification.checks).forEach(([name, passed]) => {
                    checksNode.append(make(
                        "div",
                        passed ? "ag-v7-check is-passed" : "ag-v7-check is-failed",
                        `${passed ? "?" : "?"} ${name.replaceAll("_", " ")}`
                    ));
                });
            } else {
                checksNode.textContent = "Individual checks were not supplied.";
            }

            reasonsNode.textContent =
                Array.isArray(verification.reasons) && verification.reasons.length
                ? `Findings: ${verification.reasons.join(" ? ")}`
                : "No verification failures reported.";

            if (factory.chain_id !== 97 || !factory.contract_deployed) {
                throw new Error("BNB Testnet factory verification failed.");
            }

            if (!factory.has_vault || !factory.vault_address) {
                throw new Error("No personal vault found for the configured wallet.");
            }

            const vaultAddress = factory.vault_address;

            const [vaultResponse, securityResponse] = await Promise.all([
                fetch(`/bnb/vault/${encodeURIComponent(vaultAddress)}`, {
                    cache: "no-store",
                    headers: { "Accept": "application/json" }
                }),
                fetch(`/bnb/vault/${encodeURIComponent(vaultAddress)}/security`, {
                    cache: "no-store",
                    headers: { "Accept": "application/json" }
                })
            ]);

            if (!vaultResponse.ok || !securityResponse.ok) {
                throw new Error("Unable to retrieve complete vault information.");
            }

            const [vault, security] = await Promise.all([
                vaultResponse.json(),
                securityResponse.json()
            ]);

            if (vault.chain_id !== 97 ||
                vault.vault_address.toLowerCase() !== vaultAddress.toLowerCase() ||
                security.vault_address.toLowerCase() !== vaultAddress.toLowerCase() ||
                vault.owner.toLowerCase() !== bnbOwnerAddress.toLowerCase()) {
                throw new Error("Vault response verification failed.");
            }

            const balance = Number(vault.balance_bnb);
            const dailyLimit = Number(security.daily_limit_bnb);
            const dailySpent = Number(security.daily_spent_bnb);
            const txLimit = Number(security.max_transaction_bnb);

            if (![balance, dailyLimit, dailySpent, txLimit].every(Number.isFinite)) {
                throw new Error("Invalid numerical data returned by the vault API.");
            }

            const remaining = Math.max(0, dailyLimit - dailySpent);
            const percentage = dailyLimit > 0
                ? Math.min(100, (dailySpent / dailyLimit) * 100)
                : 0;

            document.getElementById("agV7Balance").textContent =
                `${balance.toFixed(6)} BNB`;

            document.getElementById("agV7Transactions").textContent =
                Number(vault.transaction_count).toLocaleString();

            document.getElementById("agV7TxLimit").textContent =
                `${txLimit} BNB`;

            document.getElementById("agV7DailyLimit").textContent =
                `${dailyLimit} BNB`;

            document.getElementById("agV7DailySpent").textContent =
                `${dailySpent} BNB`;

            document.getElementById("agV7AllowanceText").textContent =
                `${dailySpent} / ${dailyLimit} BNB · ${percentage.toFixed(1)}%`;

            document.getElementById("agV7ProgressBar").style.width =
                `${percentage}%`;

            const pause = document.getElementById("agV7Pause");
            pause.textContent = vault.paused
                ? "Emergency pause: ACTIVE"
                : "Emergency pause: INACTIVE";
            pause.className = vault.paused ? "is-blocked" : "is-protected";

            const recovery = document.getElementById("agV7Recovery");
            const zeroAddress = "0x0000000000000000000000000000000000000000";
            const recoveryPending =
                security.pending_recovery_recipient.toLowerCase() !== zeroAddress;

            recovery.textContent = recoveryPending
                ? `Recovery: PENDING · ${security.pending_recovery_recipient}`
                : "Recovery: No pending request";

            recovery.className = recoveryPending ? "is-blocked" : "is-protected";

            document.getElementById("agV7Owner").textContent =
                `Owner: ${vault.owner}`;

            document.getElementById("agV7VaultAddress").textContent =
                `Vault: ${vaultAddress}`;

            const explorer = document.getElementById("agV7Explorer");
            explorer.href =
                `https://testnet.bscscan.com/address/${encodeURIComponent(vaultAddress)}`;

            state.textContent = "LIVE · VERIFIED";
            state.className = "ag-v11-state is-live";

            document.getElementById("agV7Updated").textContent =
                `Updated: ${new Date().toLocaleTimeString()}`;

        } catch (error) {
            console.warn("AgentGuardAI V7 dashboard:", error);

            state.textContent = "UNAVAILABLE";
            state.className = "ag-v11-state is-limited";
        } finally {
            bnbRequestRunning = false;
        }
    }

    const verifyNowButton = document.getElementById("agV7VerifyNow");
    if (verifyNowButton) {
        verifyNowButton.addEventListener("click", () => refreshBnb());
    }

    refreshBnb();
    window.setInterval(() => {
        if (!document.hidden) refreshBnb();
    }, 60000);
    refresh.addEventListener("click", refreshNear);
    refreshNear();
    window.setInterval(() => {
        if (!document.hidden) refreshNear();
    }, 60000);
    document.addEventListener("visibilitychange", () => {
        if (!document.hidden) refreshNear();
    });
})();
// AGENTGUARDAI V12 WORKSPACE EXPERIENCE
// Persistent, accessible section collapse and sidebar group preferences.
(() => {
  "use strict";
  const marker = "data-ag-v12-state-ready";
  if (document.documentElement.hasAttribute(marker)) return;
  document.documentElement.setAttribute(marker, "true");
  const safeGet = key => { try { return localStorage.getItem(key); } catch (_) { return null; } };
  const safeSet = (key, value) => { try { localStorage.setItem(key, value); } catch (_) {} };

  function installPersistentCollapse() {
    document.querySelectorAll(".ag-v10-collapse-toggle").forEach((button, index) => {
      const section = button.closest("[data-ag-v10-collapse='true']");
      const body = section && section.querySelector(":scope > .ag-v10-collapsible-body");
      if (!section || !body) return;
      const id = section.id || `section-${index}`;
      const key = `agV12:collapse:${id}`;
      const heading = button.parentElement;
      const headingId = heading.id || `agV12Heading-${id}`;
      heading.id = headingId;
      const bodyId = body.id || `agV12Body-${id}`;
      body.id = bodyId;
      button.setAttribute("aria-controls", bodyId);
      button.setAttribute("aria-label", `Toggle ${id.replace(/-/g, " ")} contents`);
      const saved = safeGet(key);
      if (saved === "collapsed" || saved === "expanded") {
        const collapsed = saved === "collapsed";
        body.hidden = collapsed;
        button.setAttribute("aria-expanded", String(!collapsed));
        const label = button.querySelector("span:last-child");
        const icon = button.querySelector(".ag-v10-collapse-icon");
        if (label) label.textContent = collapsed ? "Expand contents" : "Collapse contents";
        if (icon) icon.textContent = collapsed ? "+" : "−";
      }
      if (button.dataset.agV12Bound === "true") return;
      button.dataset.agV12Bound = "true";
      button.addEventListener("click", () => {
        window.setTimeout(() => safeSet(key, body.hidden ? "collapsed" : "expanded"), 0);
      });
    });
  }

  function installPersistentNavGroups() {
    document.querySelectorAll("#mainSidebar nav details.nav-group").forEach((group, index) => {
      const summary = group.querySelector(":scope > summary");
      if (!summary) return;
      const label = (summary.textContent || `group-${index}`).trim().toLowerCase()
        .replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
      const key = `agV12:nav:${label}`;
      const saved = safeGet(key);
      if (saved === "open") group.open = true;
      if (saved === "closed") group.open = false;
      if (group.dataset.agV12Bound === "true") return;
      group.dataset.agV12Bound = "true";
      group.addEventListener("toggle", () => safeSet(key, group.open ? "open" : "closed"));
    });
  }

  function init() {
    installPersistentCollapse();
    installPersistentNavGroups();
    if (!window.location.hash) {
      const link = document.querySelector('#mainSidebar nav a[href="#dashboard"]');
      if (link) link.setAttribute("aria-current", "page");
    }
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init, { once: true });
  else init();
})();

// AGENTGUARDAI V13 SECURITY INTELLIGENCE
// ======================================
(function () {
    "use strict";
    if (document.getElementById("agV13SecurityIntelligence")) return;

    const dashboard = document.getElementById("dashboard");
    if (!dashboard) return;

    const panel = document.createElement("section");
    panel.id = "agV13SecurityIntelligence";
    panel.className = "ag-v13-intel";
    panel.setAttribute("aria-labelledby", "agV13Title");

    panel.innerHTML = `
      <div class="ag-v13-head">
        <div>
          <span class="ag-v13-kicker">SECURITY INTELLIGENCE / V13</span>
          <h3 id="agV13Title">Risk intelligence overview</h3>
          <p>Evidence-led summary of recorded transaction assessments. This is not a network-wide threat feed.</p>
        </div>
        <button type="button" id="agV13Refresh" class="ag-v13-refresh">Refresh data</button>
      </div>
      <div class="ag-v13-source" id="agV13Source" role="status" aria-live="polite">Waiting for transaction history…</div>
      <div class="ag-v13-metrics">
        <article><span>RECORDS LOADED</span><strong id="agV13Total">—</strong><small>Latest available records</small></article>
        <article class="ag-v13-high"><span>HIGH RISK</span><strong id="agV13High">—</strong><small>Risk score ≥ 70</small></article>
        <article class="ag-v13-medium"><span>MEDIUM RISK</span><strong id="agV13Medium">—</strong><small>Risk score 40–69</small></article>
        <article class="ag-v13-low"><span>LOWER RISK</span><strong id="agV13Low">—</strong><small>Risk score &lt; 40</small></article>
      </div>
      <div class="ag-v13-grid">
        <article class="ag-v13-card">
          <div class="ag-v13-card-head"><h4>Risk distribution</h4><span>Based on loaded records</span></div>
          <div class="ag-v13-bars" id="agV13Bars">
            <p class="ag-v13-empty">No assessment data loaded.</p>
          </div>
        </article>
        <article class="ag-v13-card">
          <div class="ag-v13-card-head"><h4>Recent security events</h4><span>Latest 6 records</span></div>
          <div class="ag-v13-timeline" id="agV13Timeline">
            <p class="ag-v13-empty">No assessment data loaded.</p>
          </div>
        </article>
      </div>
      <p class="ag-v13-footnote">Risk bands reflect the backend's recorded numeric risk_score only. They do not independently confirm malicious activity. No new scans, wallet actions, signatures or transactions are initiated by this panel.</p>
    `;

    dashboard.appendChild(panel);

    const byId = id => document.getElementById(id);
    const setText = (id, value) => { const el = byId(id); if (el) el.textContent = String(value); };
    const safeDate = value => {
        if (!value) return "Time not supplied";
        const date = new Date(value);
        return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString();
    };

    function makeBar(label, count, total, cssClass) {
        const row = document.createElement("div");
        row.className = "ag-v13-bar-row";
        const top = document.createElement("div");
        top.className = "ag-v13-bar-label";
        const name = document.createElement("span");
        name.textContent = label;
        const value = document.createElement("strong");
        value.textContent = count + " / " + total;
        top.append(name, value);
        const track = document.createElement("div");
        track.className = "ag-v13-track";
        const fill = document.createElement("span");
        fill.className = "ag-v13-fill " + cssClass;
        fill.style.width = (total ? Math.round(count / total * 100) : 0) + "%";
        track.appendChild(fill);
        row.append(top, track);
        return row;
    }

    function render(transactions) {
        const valid = transactions.filter(item => Number.isFinite(Number(item.risk_score)));
        const high = valid.filter(item => Number(item.risk_score) >= 70);
        const medium = valid.filter(item => Number(item.risk_score) >= 40 && Number(item.risk_score) < 70);
        const low = valid.filter(item => Number(item.risk_score) < 40);

        setText("agV13Total", transactions.length);
        setText("agV13High", high.length);
        setText("agV13Medium", medium.length);
        setText("agV13Low", low.length);

        const bars = byId("agV13Bars");
        bars.replaceChildren();
        if (!valid.length) {
            const empty = document.createElement("p");
            empty.className = "ag-v13-empty";
            empty.textContent = "No numeric risk scores are available in the loaded records.";
            bars.appendChild(empty);
        } else {
            bars.append(
                makeBar("High", high.length, valid.length, "is-high"),
                makeBar("Medium", medium.length, valid.length, "is-medium"),
                makeBar("Lower", low.length, valid.length, "is-low")
            );
        }

        const timeline = byId("agV13Timeline");
        timeline.replaceChildren();
        const recent = transactions.slice(0, 6);
        if (!recent.length) {
            const empty = document.createElement("p");
            empty.className = "ag-v13-empty";
            empty.textContent = "No transaction assessments have been recorded yet.";
            timeline.appendChild(empty);
        }
        recent.forEach(item => {
            const row = document.createElement("div");
            row.className = "ag-v13-event";
            const marker = document.createElement("span");
            const score = Number(item.risk_score);
            marker.className = "ag-v13-event-dot " + (score >= 70 ? "is-high" : score >= 40 ? "is-medium" : "is-low");
            const body = document.createElement("div");
            const title = document.createElement("strong");
            title.textContent = item.transaction_id || "Transaction assessment";
            const detail = document.createElement("small");
            detail.textContent = [
                String(item.network || "Network unavailable").toUpperCase(),
                String(item.decision || "Decision unavailable"),
                Number.isFinite(score) ? "Risk " + score + "/100" : "Risk score unavailable",
                safeDate(item.created_at || item.timestamp || item.created)
            ].join(" · ");
            body.append(title, detail);
            row.append(marker, body);
            timeline.appendChild(row);
        });
    }

    async function refresh() {
        const button = byId("agV13Refresh");
        button.disabled = true;
        setText("agV13Source", "Loading recorded assessment history…");
        try {
            const response = await fetch("/transactions/history?limit=8", {
                method: "GET",
                credentials: "same-origin",
                cache: "no-store",
                headers: { "Accept": "application/json" }
            });
            const data = await response.json();
            if (response.status === 401) {
                setText("agV13Source", "Private history requires authentication. No private records are displayed.");
                render([]);
                return;
            }
            if (!response.ok) throw new Error(data.detail || "History endpoint unavailable.");
            const records = Array.isArray(data.transactions) ? data.transactions : [];
            render(records);
            setText("agV13Source", "Source: transaction history API · " + records.length + " record(s) returned · Updated " + new Date().toLocaleTimeString());
        } catch (error) {
            setText("agV13Source", "Assessment history unavailable: " + (error.message || "Unknown error"));
            render([]);
        } finally {
            button.disabled = false;
        }
    }

    byId("agV13Refresh").addEventListener("click", refresh);
    refresh();
    window.setInterval(() => { if (!document.hidden) refresh(); }, 60000);
    document.addEventListener("visibilitychange", () => { if (!document.hidden) refresh(); });
})();

// AGENTGUARDAI V14 THREAT INVESTIGATION
// =====================================
(function () {
    "use strict";
    if (document.getElementById("agV14Investigation")) return;

    const dashboard = document.getElementById("dashboard");
    if (!dashboard) return;

    const root = document.createElement("section");
    root.id = "agV14Investigation";
    root.className = "ag-v14-investigation";
    root.setAttribute("aria-labelledby", "agV14Title");
    root.innerHTML = `
      <div class="ag-v14-heading">
        <div>
          <span class="ag-v14-kicker">SECURITY INTELLIGENCE / V14</span>
          <h3 id="agV14Title">Threat investigation</h3>
          <p>Inspect recorded assessments, evidence and recommended next steps. Select an event to open its investigation record.</p>
        </div>
        <button type="button" id="agV14Refresh" class="ag-v14-button">Refresh records</button>
      </div>
      <div id="agV14Status" class="ag-v14-status" role="status" aria-live="polite">Loading assessment records…</div>
      <div class="ag-v14-layout">
        <section class="ag-v14-list-card" aria-label="Recorded assessments">
          <div class="ag-v14-list-head">
            <h4>Recorded assessments</h4>
            <label class="ag-v14-filter">Risk level
              <select id="agV14Filter">
                <option value="all">All records</option>
                <option value="high">High (70–100)</option>
                <option value="medium">Medium (40–69)</option>
                <option value="low">Lower (0–39)</option>
              </select>
            </label>
          </div>
          <div id="agV14Records" class="ag-v14-records"><p class="ag-v14-empty">Loading…</p></div>
        </section>
        <section class="ag-v14-detail-card" aria-label="Selected assessment investigation">
          <div class="ag-v14-detail-head">
            <div><span class="ag-v14-kicker">INVESTIGATION RECORD</span><h4 id="agV14DetailTitle">Select an assessment</h4></div>
            <span id="agV14RiskBadge" class="ag-v14-risk-badge">NO RECORD</span>
          </div>
          <div id="agV14Detail" class="ag-v14-detail">
            <p class="ag-v14-empty">Choose a recorded assessment on the left to inspect its available evidence.</p>
          </div>
        </section>
      </div>
      <p class="ag-v14-disclaimer">Investigation content is limited to fields returned by the transaction-history API. A risk score or rule finding is an indicator for review, not proof of malicious intent. Recommendations are guidance, not an automatic action. This panel does not scan new addresses, connect wallets, sign messages or submit transactions.</p>
    `;
    dashboard.appendChild(root);

    const $ = id => document.getElementById(id);
    let records = [];
    let selectedId = null;

    function safeText(value, fallback = "Not provided") {
        if (value === null || value === undefined || value === "") return fallback;
        if (typeof value === "object") return JSON.stringify(value);
        return String(value);
    }
    function dateText(value) {
        if (!value) return "Date unavailable";
        const date = new Date(value);
        return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString();
    }
    function scoreOf(item) {
        const n = Number(item && item.risk_score);
        return Number.isFinite(n) ? n : null;
    }
    function bandOf(score) {
        if (score === null) return "unknown";
        if (score >= 70) return "high";
        if (score >= 40) return "medium";
        return "low";
    }
    function appendField(parent, label, value) {
        const box = document.createElement("div");
        box.className = "ag-v14-field";
        const heading = document.createElement("span");
        heading.textContent = label;
        const content = document.createElement("p");
        content.textContent = safeText(value);
        box.append(heading, content);
        parent.appendChild(box);
    }
    function appendList(parent, label, values, emptyMessage) {
        const section = document.createElement("section");
        section.className = "ag-v14-evidence";
        const heading = document.createElement("h5");
        heading.textContent = label;
        section.appendChild(heading);
        const list = document.createElement("ul");
        const items = Array.isArray(values) ? values : (values ? [values] : []);
        if (!items.length) {
            const li = document.createElement("li");
            li.className = "ag-v14-muted";
            li.textContent = emptyMessage;
            list.appendChild(li);
        } else {
            items.forEach(value => {
                const li = document.createElement("li");
                li.textContent = typeof value === "string" ? value : JSON.stringify(value);
                list.appendChild(li);
            });
        }
        section.appendChild(list);
        parent.appendChild(section);
    }

    function showDetail(item) {
        selectedId = String(item.transaction_id || item.id || "");
        const score = scoreOf(item);
        const band = bandOf(score);
        $("agV14DetailTitle").textContent = safeText(item.transaction_id, "Transaction assessment");
        const badge = $("agV14RiskBadge");
        badge.textContent = score === null ? "SCORE UNAVAILABLE" : band.toUpperCase() + " · " + score + "/100";
        badge.className = "ag-v14-risk-badge is-" + band;

        const detail = $("agV14Detail");
        detail.replaceChildren();

        const summary = document.createElement("div");
        summary.className = "ag-v14-summary";
        const scoreLine = document.createElement("strong");
        scoreLine.textContent = score === null ? "No numeric risk score supplied" : "Recorded risk score: " + score + "/100";
        const explain = document.createElement("p");
        explain.textContent = score === null
            ? "The API did not provide a numeric risk score for this record."
            : band === "high"
                ? "This record falls in the high review band (70–100). Review the evidence below before taking any action."
                : band === "medium"
                    ? "This record falls in the medium review band (40–69). Check the recorded signals and transaction context."
                    : "This record falls in the lower review band (0–39). Lower score does not guarantee that an interaction is safe.";
        summary.append(scoreLine, explain);
        detail.appendChild(summary);

        const grid = document.createElement("div");
        grid.className = "ag-v14-fields";
        appendField(grid, "Network", safeText(item.network, "Unknown").toUpperCase());
        appendField(grid, "Decision", item.decision);
        appendField(grid, "Execution status", item.execution_status ? String(item.execution_status).replaceAll("_", " ") : null);
        appendField(grid, "Amount", item.amount);
        appendField(grid, "Recipient address", item.recipient_address);
        appendField(grid, "Assessed at", dateText(item.assessed_at || item.created_at || item.timestamp));
        detail.appendChild(grid);

        // Universal transaction explorer and internal security evidence.
        const evidencePanel = document.createElement("section");
        evidencePanel.className = "ag-v14-summary";

        const isBlocked = Boolean(
            item.evidence_id ||
            item.decision === "BLOCK" ||
            item.execution_status === "BLOCKED"
        );

        if (isBlocked) {
            const heading = document.createElement("strong");
            heading.textContent = "BLOCKED — SECURITY EVIDENCE";
            evidencePanel.appendChild(heading);

            const evidenceId = document.createElement("p");
            evidenceId.textContent = "Evidence ID: " +
                safeText(item.evidence_id, "Evidence reference unavailable");
            evidencePanel.appendChild(evidenceId);

            const reason = document.createElement("p");
            reason.textContent = "Blocking reason: " +
                safeText(item.blocking_reason, "See recorded reasons below");
            evidencePanel.appendChild(reason);

            const explanation = document.createElement("p");
            explanation.textContent =
                "This transaction was blocked before broadcast. This is an AgentGuardAI security record, not an on-chain transaction.";
            evidencePanel.appendChild(explanation);
        }

        if (item.chain_id !== null && item.chain_id !== undefined) {
            const chain = document.createElement("p");
            chain.textContent = "Chain ID: " + String(item.chain_id);
            evidencePanel.appendChild(chain);
        }

        // Only allow known HTTPS explorer hosts.
        if (typeof item.explorer_url === "string" && item.explorer_url) {
            try {
                const parsed = new URL(item.explorer_url);
                const allowedHosts = new Set([
                    "etherscan.io",
                    "sepolia.etherscan.io",
                    "bscscan.com",
                    "testnet.bscscan.com",
                    "polygonscan.com",
                    "amoy.polygonscan.com",
                    "arbiscan.io",
                    "sepolia.arbiscan.io",
                    "optimistic.etherscan.io",
                    "sepolia-optimism.etherscan.io",
                    "basescan.org",
                    "sepolia.basescan.org",
                    "snowtrace.io",
                    "testnet.snowtrace.io",
                    "nearblocks.io",
                    "testnet.nearblocks.io"
                ]);

                if (parsed.protocol === "https:" && allowedHosts.has(parsed.hostname)) {
                    const link = document.createElement("a");
                    link.href = parsed.href;
                    link.target = "_blank";
                    link.rel = "noopener noreferrer";
                    link.textContent = "View on Blockchain Explorer ↗";
                    link.className = "ag-v14-explorer-link";
                    evidencePanel.appendChild(link);
                }
            } catch (_) {
                // Invalid or untrusted explorer URL: do not render a link.
            }
        }

        if (evidencePanel.childNodes.length) {
            detail.appendChild(evidencePanel);
        }

        appendList(detail, "Recorded reasons / signals", item.reasons || item.findings, "No reason or finding details were included in this history record.");
        appendList(detail, "Recorded recommendations", item.recommendations, "No recommendations were included in this history record.");

        const footer = document.createElement("p");
        footer.className = "ag-v14-record-note";
        footer.textContent = "Assessment ID: " + safeText(item.transaction_id || item.id, "Not supplied") + ". Details shown only when present in the API response.";
        detail.appendChild(footer);

        renderRecords();
    }

    function renderRecords() {
        const list = $("agV14Records");
        const filter = $("agV14Filter").value;
        const filtered = records.filter(item => filter === "all" || bandOf(scoreOf(item)) === filter);
        list.replaceChildren();
        if (!filtered.length) {
            const empty = document.createElement("p");
            empty.className = "ag-v14-empty";
            empty.textContent = records.length ? "No records match this risk filter." : "No transaction assessments have been recorded.";
            list.appendChild(empty);
            return;
        }
        filtered.forEach(item => {
            const button = document.createElement("button");
            button.type = "button";
            button.className = "ag-v14-record" + (String(item.transaction_id || item.id || "") === selectedId ? " is-selected" : "");
            const top = document.createElement("span");
            top.className = "ag-v14-record-top";
            const title = document.createElement("strong");
            title.textContent = safeText(item.transaction_id, "Transaction assessment");
            const score = scoreOf(item);
            const badge = document.createElement("em");
            badge.className = "ag-v14-mini-badge is-" + bandOf(score);
            badge.textContent = score === null ? "N/A" : score + "/100";
            top.append(title, badge);
            const meta = document.createElement("small");
            meta.textContent = safeText(item.network, "Unknown network").toUpperCase() + " · " + safeText(item.decision, "Decision unavailable") + " · " + dateText(item.assessed_at || item.created_at || item.timestamp);
            button.append(top, meta);
            button.addEventListener("click", () => showDetail(item));
            list.appendChild(button);
        });
    }

    async function refresh() {
        const button = $("agV14Refresh");
        button.disabled = true;
        $("agV14Status").textContent = "Loading recorded assessments…";
        try {
            const response = await fetch("/transactions/history?limit=50", {
                method: "GET",
                credentials: "same-origin",
                cache: "no-store",
                headers: { "Accept": "application/json" }
            });
            const data = await response.json();
            if (response.status === 401) {
                records = [];
                renderRecords();
                $("agV14Detail").textContent = "Sign in to view private transaction history. Public or anonymous assessments are not shown here.";
                $("agV14Status").textContent = "Authentication required for private history.";
                return;
            }
            if (!response.ok) throw new Error(data.detail || "Transaction history unavailable.");
            records = Array.isArray(data.transactions) ? data.transactions : [];
            $("agV14Status").textContent = records.length + " recorded assessment(s) loaded · Updated " + new Date().toLocaleTimeString();
            renderRecords();
            const stillSelected = records.find(item => String(item.transaction_id || item.id || "") === selectedId);
            if (stillSelected) showDetail(stillSelected);
            else if (records.length) showDetail(records[0]);
            else {
                $("agV14DetailTitle").textContent = "No assessment selected";
                $("agV14RiskBadge").textContent = "NO RECORD";
                $("agV14Detail").textContent = "No transaction assessments have been recorded yet.";
            }
        } catch (error) {
            $("agV14Status").textContent = "Unable to load investigation records: " + (error.message || "Unknown error");
            records = [];
            renderRecords();
        } finally {
            button.disabled = false;
        }
    }

    $("agV14Refresh").addEventListener("click", refresh);
    $("agV14Filter").addEventListener("change", renderRecords);
    refresh();
    window.setInterval(() => { if (!document.hidden) refresh(); }, 60000);
    document.addEventListener("visibilitychange", () => { if (!document.hidden) refresh(); });
})();


// AGENTGUARDAI_V15_HEADER_ACCESS
// Header shortcuts reuse existing account and wallet flows; no duplicate auth logic.
(() => {
    const accountLink = document.getElementById("agV15AccountLink");
    const walletButton = document.getElementById("agV15WalletConnect");
    const walletIndicator = document.getElementById("agV15WalletIndicator");
    const existingWalletButton = document.getElementById("ag-connect-wallet");
    const walletAccount = document.getElementById("ag-wallet-account");

    if (walletButton && existingWalletButton) {
        walletButton.addEventListener("click", () => {
            existingWalletButton.click();
        });
    }

    const syncWalletLabel = () => {
        const label = walletAccount ? walletAccount.textContent.trim() : "";
        const labelMatch = label.match(/0x[a-fA-F0-9]{6,}/);
        const providerAddress = window.ethereum?.selectedAddress || "";
        const address = labelMatch?.[0] ||
            (/^0x[a-fA-F0-9]{6,}$/i.test(providerAddress) ? providerAddress : "");

        const connected = Boolean(address);
        const display = connected
            ? (labelMatch ? label : `${address.slice(0, 6)}…${address.slice(-4)}`)
            : "Wallet not connected";

        if (walletIndicator) walletIndicator.textContent = display;
        if (walletButton) {
            walletButton.textContent = connected ? "Wallet Connected" : "Connect Wallet";
            walletButton.setAttribute(
                "aria-label",
                connected ? "Wallet connected. Open wallet authorization section" : "Connect EVM wallet"
            );
        }
    };

    if (walletButton && existingWalletButton) {
        existingWalletButton.addEventListener("click", () => window.setTimeout(syncWalletLabel, 250));
    }
    if (walletAccount && typeof MutationObserver !== "undefined") {
        new MutationObserver(syncWalletLabel).observe(walletAccount, { childList: true, subtree: true, characterData: true });
    }
    if (window.ethereum && typeof window.ethereum.on === "function") {
        window.ethereum.on("accountsChanged", () => window.setTimeout(syncWalletLabel, 100));
        window.ethereum.on("chainChanged", () => window.setTimeout(syncWalletLabel, 100));
    }
    syncWalletLabel();
})();



// AGENTGUARDAI_V15_1_AUTHENTICATED_HEADER
// Server-verified account state controls header actions. Wallet status remains visible.
(() => {
    const accessActions = document.querySelector(".ag-v15-access-actions");
    const accountLink = document.getElementById("agV15AccountLink");
    const walletButton = document.getElementById("agV15WalletConnect");
    const walletIndicator = document.getElementById("agV15WalletIndicator");
    const existingLogout = document.getElementById("logoutAccount");
    if (!accessActions || !accountLink || !walletButton || !existingLogout) return;

    let headerLogout = document.getElementById("agV15HeaderLogout");
    if (!headerLogout) {
        headerLogout = document.createElement("button");
        headerLogout.type = "button";
        headerLogout.id = "agV15HeaderLogout";
        headerLogout.className = "ag-v15-header-button ag-v15-logout-button";
        headerLogout.textContent = "Log out";
        headerLogout.hidden = true;
        headerLogout.addEventListener("click", () => existingLogout.click());
        accessActions.appendChild(headerLogout);
    }

    const setAuthenticated = (authenticated) => {
        accountLink.hidden = authenticated;
        walletButton.hidden = authenticated;
        headerLogout.hidden = !authenticated;
        accessActions.classList.toggle("ag-v15-authenticated", authenticated);
        if (walletIndicator) walletIndicator.hidden = false;
    };

    const refreshAuthState = async () => {
        try {
            const response = await fetch("/auth/me", {
                method: "GET",
                credentials: "same-origin",
                cache: "no-store",
                headers: { "Accept": "application/json" }
            });
            setAuthenticated(response.ok);
        } catch (_) {
            // If session state cannot be verified, retain signed-out controls.
            setAuthenticated(false);
        }
    };

    // Existing authentication handlers run first; refresh after they complete.
    const loginButton = document.getElementById("loginAccount");
    if (loginButton) loginButton.addEventListener("click", () => window.setTimeout(refreshAuthState, 500));
    existingLogout.addEventListener("click", () => window.setTimeout(refreshAuthState, 500));

    window.addEventListener("pageshow", refreshAuthState);
    document.addEventListener("visibilitychange", () => {
        if (!document.hidden) refreshAuthState();
    });
    refreshAuthState();
})();



// AGENTGUARDAI_V15_2_WALLET_PENDING_VISIBILITY
// Account login hides account entry only. Wallet connect remains until an EVM account is connected.
(() => {
    const accountLink = document.getElementById("agV15AccountLink");
    const walletButton = document.getElementById("agV15WalletConnect");
    const walletIndicator = document.getElementById("agV15WalletIndicator");
    const logoutButton = document.getElementById("agV15HeaderLogout");
    const existingWalletButton = document.getElementById("ag-connect-wallet");
    const walletAccount = document.getElementById("ag-wallet-account");
    if (!accountLink || !walletButton || !logoutButton) return;

    let authenticated = false;
    let walletConnected = false;

    const detectWallet = () => {
        const label = walletAccount ? walletAccount.textContent.trim() : "";
        const labelMatch = label.match(/0x[a-fA-F0-9]{6,}/);
        const providerAddress = window.ethereum?.selectedAddress || "";
        const address = labelMatch?.[0] ||
            (/^0x[a-fA-F0-9]{6,}$/i.test(providerAddress) ? providerAddress : "");

        walletConnected = Boolean(address);

        if (walletIndicator) {
            walletIndicator.hidden = false;
            walletIndicator.textContent = walletConnected
                ? (labelMatch ? label : `${address.slice(0, 6)}…${address.slice(-4)}`)
                : "Wallet not connected";
        }

        walletButton.hidden = walletConnected;
        walletButton.textContent = walletConnected ? "Wallet Connected" : "Connect Wallet";
    };

    const applyHeaderState = () => {
        accountLink.hidden = authenticated;
        logoutButton.hidden = !authenticated;
        detectWallet();
    };

    const refreshAccountState = async () => {
        try {
            const response = await fetch("/auth/me", {
                method: "GET",
                credentials: "same-origin",
                cache: "no-store",
                headers: { "Accept": "application/json" }
            });
            authenticated = response.ok;
        } catch (_) {
            authenticated = false;
        }
        applyHeaderState();
    };

    if (walletButton && existingWalletButton) {
        walletButton.addEventListener("click", () => {
            // Keep the header action visible until the existing connection flow reports an account.
            window.setTimeout(detectWallet, 300);
            window.setTimeout(detectWallet, 1000);
            window.setTimeout(detectWallet, 2200);
        });
        existingWalletButton.addEventListener("click", () => {
            window.setTimeout(detectWallet, 300);
            window.setTimeout(detectWallet, 1000);
            window.setTimeout(detectWallet, 2200);
        });
    }

    if (walletAccount && typeof MutationObserver !== "undefined") {
        new MutationObserver(detectWallet).observe(walletAccount, {
            childList: true, subtree: true, characterData: true
        });
    }
    if (window.ethereum && typeof window.ethereum.on === "function") {
        window.ethereum.on("accountsChanged", () => window.setTimeout(detectWallet, 150));
        window.ethereum.on("chainChanged", () => window.setTimeout(detectWallet, 250));
    }

    window.addEventListener("pageshow", refreshAccountState);
    document.addEventListener("visibilitychange", () => {
        if (!document.hidden) refreshAccountState();
    });
    refreshAccountState();
    // Reconcile with the earlier V15.1 handler, which hid Connect Wallet on login.
    window.setInterval(applyHeaderState, 1200);
})();



// AGENTGUARDAI_V15_3_HIDE_AUTH_CARD
// Hide only the email/password account-access card after server-confirmed login.
// Keep email verification and Approval Key/recovery areas untouched.
(() => {
    const accountCard = document.getElementById("account-access");
    const headerLogout = document.getElementById("agV15HeaderLogout");
    const headerLogin = document.getElementById("agV15AccountLink");
    if (!accountCard) return;

    let loggedIn = false;
    let requestInFlight = false;

    const render = () => {
        accountCard.hidden = loggedIn;
        accountCard.setAttribute("aria-hidden", loggedIn ? "true" : "false");
        if (headerLogout) headerLogout.hidden = !loggedIn;
        if (headerLogin) headerLogin.hidden = loggedIn;
    };

    const checkSession = async () => {
        if (requestInFlight) return;
        requestInFlight = true;
        try {
            const response = await fetch("/auth/me", {
                method: "GET",
                credentials: "same-origin",
                cache: "no-store",
                headers: { "Accept": "application/json" }
            });
            loggedIn = response.ok;
        } catch (_) {
            // Fail open for the sign-in form if session status cannot be confirmed.
            loggedIn = false;
        } finally {
            requestInFlight = false;
            render();
        }
    };

    const loginButton = document.getElementById("loginAccount");
    const registerButton = document.getElementById("registerAccount");
    const logoutButton = document.getElementById("logoutAccount");

    if (loginButton) loginButton.addEventListener("click", () => window.setTimeout(checkSession, 600));
    if (registerButton) registerButton.addEventListener("click", () => window.setTimeout(checkSession, 600));
    if (logoutButton) logoutButton.addEventListener("click", () => window.setTimeout(checkSession, 600));
    if (headerLogout) headerLogout.addEventListener("click", () => window.setTimeout(checkSession, 700));

    window.addEventListener("pageshow", checkSession);
    document.addEventListener("visibilitychange", () => {
        if (!document.hidden) checkSession();
    });
    checkSession();
})();



// AGENTGUARDAI_V16_AUTH_STATUS_BADGE
// Show a server-confirmed account status after login instead of the login/signup action.
// Wallet connection visibility remains independent from account authentication.
(() => {
    const actions = document.querySelector(".ag-v15-access-actions");
    const accountLink = document.getElementById("agV15AccountLink");
    const walletButton = document.getElementById("agV15WalletConnect");
    const walletIndicator = document.getElementById("agV15WalletIndicator");
    const headerLogout = document.getElementById("agV15HeaderLogout");
    if (!actions || !accountLink || !walletButton || !headerLogout) return;

    let accountStatus = document.getElementById("agV15AccountStatus");
    if (!accountStatus) {
        accountStatus = document.createElement("span");
        accountStatus.id = "agV15AccountStatus";
        accountStatus.className = "ag-v15-account-status";
        accountStatus.setAttribute("role", "status");
        accountStatus.setAttribute("aria-live", "polite");
        accountStatus.textContent = "Account Active";
        actions.insertBefore(accountStatus, accountLink);
    }

    let checking = false;
    let lastAuthenticated = null;

    const render = (authenticated) => {
        accountLink.hidden = authenticated;
        accountStatus.hidden = !authenticated;
        headerLogout.hidden = !authenticated;

        // Do not couple wallet availability to account login.
        // Wallet button visibility remains under the existing wallet-state logic.
        if (walletIndicator) walletIndicator.hidden = false;

        actions.classList.toggle("ag-v15-authenticated", authenticated);
        actions.classList.toggle("ag-v15-account-active", authenticated);
        lastAuthenticated = authenticated;
    };

    const refreshSession = async () => {
        if (checking) return;
        checking = true;
        try {
            const response = await fetch("/auth/me", {
                method: "GET",
                credentials: "same-origin",
                cache: "no-store",
                headers: { "Accept": "application/json" }
            });
            // The backend session endpoint is authoritative. Registration alone
            // does not mark an account active until a valid session exists.
            render(response.ok);
        } catch (_) {
            // Fail closed for the status badge, but restore sign-in access.
            render(false);
        } finally {
            checking = false;
        }
    };

    const scheduleRefresh = (delay) => window.setTimeout(refreshSession, delay);

    const loginButton = document.getElementById("loginAccount");
    const registerButton = document.getElementById("registerAccount");
    const formLogout = document.getElementById("logoutAccount");

    if (loginButton) loginButton.addEventListener("click", () => scheduleRefresh(700));
    if (registerButton) registerButton.addEventListener("click", () => scheduleRefresh(700));
    if (formLogout) formLogout.addEventListener("click", () => scheduleRefresh(700));
    headerLogout.addEventListener("click", () => scheduleRefresh(800));

    window.addEventListener("pageshow", refreshSession);
    document.addEventListener("visibilitychange", () => {
        if (!document.hidden) refreshSession();
    });

    // If another existing auth script updates header state, reconcile after it.
    refreshSession();
})();



// AGENTGUARDAI_V16_3_REMOVE_SYSTEM_ONLINE
// Hide only the decorative "System Online" badge; do not alter account or wallet controls.
(() => {
    const hideSystemOnline = () => {
        const knownSelectors = [
            "#systemStatus",
            "#system-status",
            ".system-status",
            ".system-online",
            ".system-online-status",
            "[data-system-status]"
        ];

        knownSelectors.forEach((selector) => {
            document.querySelectorAll(selector).forEach((element) => {
                element.hidden = true;
                element.setAttribute("aria-hidden", "true");
                element.style.setProperty("display", "none", "important");
            });
        });

        // Fallback for markup where the status element has no stable ID/class.
        // Match only an element whose complete visible text is exactly "System Online".
        document.querySelectorAll("header *, .topbar *").forEach((element) => {
            if (element.children.length === 0 &&
                (element.textContent || "").trim().replace(/\s+/g, " ") === "System Online") {
                element.hidden = true;
                element.setAttribute("aria-hidden", "true");
                element.style.setProperty("display", "none", "important");
            }
        });
    };

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", hideSystemOnline, { once: true });
    } else {
        hideSystemOnline();
    }

    // Some existing header scripts render asynchronously; re-apply only to the badge.
    const observer = new MutationObserver(hideSystemOnline);
    observer.observe(document.documentElement, { childList: true, subtree: true });
    window.setTimeout(() => observer.disconnect(), 15000);
})();



// ------------------------------------------------------------------
// Trusted recipients (server-side trust, finding F-1)
// ------------------------------------------------------------------

async function saveTrustedRecipient(network, recipientAddress) {
    const response = await fetch("/trusted-recipients", {
        method: "POST",
        credentials: "same-origin",
        headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": csrfToken()
        },
        body: JSON.stringify({
            network: network,
            recipient_address: recipientAddress,
            label: "Saved from dashboard"
        })
    });
    if (response.status === 401) {
        // Not signed in: the recipient is evaluated as unknown, which is the safe default.
        return false;
    }
    if (!response.ok) {
        const data = await response.json().catch(() => ({}));
        throw new Error(data.detail || "Could not save the trusted recipient.");
    }
    loadTrustedRecipients();
    return true;
}

async function loadTrustedRecipients() {
    const list = document.getElementById("trusted-recipients-list");
    const status = document.getElementById("trusted-recipients-status");
    if (!list || !status) return;
    list.replaceChildren();
    try {
        const response = await fetch("/trusted-recipients", { credentials: "same-origin" });
        if (response.status === 401) {
            status.textContent = "Sign in to manage trusted recipients.";
            return;
        }
        const data = await response.json();
        const items = Array.isArray(data.trusted_recipients) ? data.trusted_recipients : [];
        status.textContent = items.length
            ? "Only these recipients count as known. Everything else needs your confirmation."
            : "No trusted recipients yet. Tick \"Trust this recipient\" when inspecting a transaction to add one.";
        for (const item of items) {
            const row = document.createElement("li");
            const text = document.createElement("span");
            text.textContent = `${item.network.toUpperCase()} · ${item.address}`;
            const remove = document.createElement("button");
            remove.type = "button";
            remove.textContent = "Remove";
            remove.addEventListener("click", async () => {
                remove.disabled = true;
                const result = await fetch(`/trusted-recipients/${encodeURIComponent(item.id)}`, {
                    method: "DELETE",
                    credentials: "same-origin",
                    headers: { "X-CSRF-Token": csrfToken() }
                });
                if (!result.ok) remove.disabled = false;
                loadTrustedRecipients();
            });
            row.append(text, remove);
            list.append(row);
        }
    } catch (error) {
        status.textContent = "Trusted recipients could not be loaded.";
    }
}

document.getElementById("trusted-recipients-panel")?.addEventListener("toggle", (event) => {
    if (event.target.open) loadTrustedRecipients();
});


// ------------------------------------------------------------------
// Per-agent policies (Phase 7): limits bound to each API key
// ------------------------------------------------------------------

const AGENT_POLICY_NETWORKS = ["near", "ethereum", "bnb", "solana"];

async function toggleAgentPolicyEditor(key, row) {
    const existing = row.nextElementSibling;
    if (existing && existing.classList.contains("agent-policy-row")) {
        existing.remove();
        return;
    }
    const editorRow = document.createElement("tr");
    editorRow.className = "agent-policy-row";
    const cell = document.createElement("td");
    cell.colSpan = 6;
    editorRow.appendChild(cell);
    row.after(editorRow);
    cell.textContent = "Loading agent limits...";

    let current = null;
    let usedToday = 0;
    try {
        const response = await fetch(`/developer/api-keys/${encodeURIComponent(key.id)}/policy`, {
            credentials: "same-origin"
        });
        const data = await response.json();
        if (!response.ok) throw new Error(data.detail || "Could not load agent limits.");
        current = data.policy;
        usedToday = Number(data.permitted_volume_today) || 0;
    } catch (error) {
        cell.textContent = error.message;
        return;
    }

    cell.replaceChildren();
    const form = document.createElement("form");
    form.className = "agent-policy-form";

    const makeNumber = (labelText, value) => {
        const label = document.createElement("label");
        label.textContent = labelText;
        const input = document.createElement("input");
        input.type = "number";
        input.min = "0";
        input.step = "any";
        input.placeholder = "No limit";
        if (value !== null && value !== undefined) input.value = String(value);
        label.appendChild(input);
        form.appendChild(label);
        return input;
    };
    const maxInput = makeNumber("Max per transaction", current && current.max_transaction_amount);
    const dailyInput = makeNumber("Daily limit", current && current.daily_limit);

    const networks = document.createElement("fieldset");
    const legend = document.createElement("legend");
    legend.textContent = "Allowed networks (none ticked = all)";
    networks.appendChild(legend);
    const allowed = (current && current.allowed_networks) || [];
    const networkBoxes = AGENT_POLICY_NETWORKS.map(name => {
        const label = document.createElement("label");
        const box = document.createElement("input");
        box.type = "checkbox";
        box.value = name;
        box.checked = allowed.includes(name);
        label.append(box, " " + name.toUpperCase());
        networks.appendChild(label);
        return box;
    });
    form.appendChild(networks);

    const approvalLabel = document.createElement("label");
    const approvalBox = document.createElement("input");
    approvalBox.type = "checkbox";
    approvalBox.checked = Boolean(current && current.always_require_approval);
    approvalLabel.append(approvalBox, " Always require human approval");
    form.appendChild(approvalLabel);

    const usage = document.createElement("p");
    usage.className = "agent-policy-usage";
    usage.textContent = `Permitted today: ${usedToday}`;
    form.appendChild(usage);

    const save = document.createElement("button");
    save.type = "submit";
    save.textContent = "Save limits";
    const status = document.createElement("span");
    status.className = "agent-policy-status";
    status.setAttribute("role", "status");
    form.append(save, status);

    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        const toNumber = input => input.value.trim() === "" ? null : Number(input.value);
        const picked = networkBoxes.filter(box => box.checked).map(box => box.value);
        save.disabled = true;
        status.textContent = "Saving...";
        try {
            const response = await fetch(`/developer/api-keys/${encodeURIComponent(key.id)}/policy`, {
                method: "PUT",
                credentials: "same-origin",
                headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken() },
                body: JSON.stringify({
                    max_transaction_amount: toNumber(maxInput),
                    daily_limit: toNumber(dailyInput),
                    allowed_networks: picked.length ? picked : null,
                    always_require_approval: approvalBox.checked
                })
            });
            const data = await response.json().catch(() => ({}));
            if (!response.ok) throw new Error(data.detail || "Could not save agent limits.");
            status.textContent = "Saved. These limits apply to the next request from this agent.";
        } catch (error) {
            status.textContent = error.message;
        } finally {
            save.disabled = false;
        }
    });

    cell.appendChild(form);
}


// ------------------------------------------------------------------
// AccessShield multi-chain + Sentinel pages (Phases 3, 4 and 8)
// ------------------------------------------------------------------
(() => {
    const $ = id => document.getElementById(id);
    const el = (tag, text, cls) => { const e = document.createElement(tag); if (text !== undefined) e.textContent = text; if (cls) e.className = cls; return e; };
    const when = ts => ts ? new Date(ts * 1000).toLocaleString() : "never";
    const jsonOrError = async response => {
        const data = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(response.status === 401 ? "Sign in first." : (data.detail || "Request failed."));
        return data;
    };
    const post = (url, body, method = "POST") => fetch(url, { method, credentials: "same-origin",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken() },
        body: body === undefined ? undefined : JSON.stringify(body) }).then(jsonOrError);
    const get = url => fetch(url, { credentials: "same-origin" }).then(jsonOrError);

    // ---------------- AccessShield ----------------
    function renderScan(scan) {
        const summary = $("chainShieldSummary"), rows = $("chainShieldRows"), table = $("chainShieldTable");
        summary.replaceChildren(); rows.replaceChildren();
        const s = scan.summary;
        summary.append(el("strong", s.headline), el("span", ` · ${s.total} permission(s) · exposure ${s.exposure_score}/100`));
        for (const level of ["critical", "high", "medium", "low"]) {
            if (s.by_risk[level]) summary.append(el("span", `${s.by_risk[level]} ${level}`, `ag-risk-pill ag-risk-${level}`));
        }
        summary.hidden = false;
        for (const p of scan.permissions) {
            const tr = document.createElement("tr");
            tr.append(el("td", p.risk.toUpperCase(), `ag-risk-cell ag-risk-${p.risk}`),
                el("td", p.kind.replace(/_/g, " ") + (p.unlimited ? " (unlimited)" : "")),
                el("td", (p.details && (p.details.spender_label || p.details.operator_label || p.details.delegate_label)) || p.grantee),
                el("td", p.asset || "—"));
            const revoke = el("td");
            revoke.append(el("div", p.revoke.instructions || p.revoke.method || ""));
            if (p.revoke.calldata) {
                const copy = el("button", "Copy calldata", "ag-copy-button");
                copy.type = "button";
                copy.addEventListener("click", () => navigator.clipboard && navigator.clipboard.writeText(p.revoke.calldata));
                revoke.append(copy);
            }
            tr.append(revoke);
            rows.append(tr);
        }
        table.hidden = scan.permissions.length === 0;
        const changes = $("chainShieldChanges");
        const c = scan.changes || {};
        changes.replaceChildren();
        if (c.first_scan) changes.append(el("span", "First scan of this wallet: future scans will show what changed."));
        else changes.append(el("span", `Since last scan: ${c.added.length} new, ${c.removed.length} removed, ${c.changed.length} changed.`));
        changes.hidden = false;
    }

    async function loadScanHistory() {
        const list = $("chainShieldHistory");
        try {
            const data = await get("/access-shield/scans?limit=10");
            list.replaceChildren();
            if (!data.scans.length) { list.append(el("li", "No scans yet.")); return; }
            for (const scan of data.scans) {
                const li = el("li");
                const open = el("button", `${scan.network.toUpperCase()} · ${scan.account}`, "ag-link-button");
                open.type = "button";
                open.addEventListener("click", async () => renderScan((await get(`/access-shield/scans/${scan.id}`)).scan));
                li.append(open, el("span", ` — ${scan.summary.headline} · ${when(scan.scanned_at)}`));
                list.append(li);
            }
        } catch (error) { list.replaceChildren(el("li", error.message)); }
    }

    $("chainShieldForm")?.addEventListener("submit", async event => {
        event.preventDefault();
        const status = $("chainShieldStatus"), button = $("chainShieldScan");
        button.disabled = true;
        status.textContent = "Scanning on-chain permissions…";
        try {
            const scan = await post("/access-shield/scan", { network: $("chainShieldNetwork").value,
                account: $("chainShieldAccount").value.trim() });
            renderScan(scan);
            status.textContent = `Scanned ${scan.account} on ${scan.network} at ${when(scan.scanned_at)}.`;
            loadScanHistory();
        } catch (error) { status.textContent = error.message; }
        finally { button.disabled = false; }
    });

    // ---------------- Sentinel ----------------
    async function loadSentinel() {
        const watches = $("sentinelWatches"), alerts = $("sentinelAlerts"), worker = $("sentinelWorkerStatus");
        if (!watches) return;
        try {
            const [w, a, st] = await Promise.all([get("/sentinel/watches"),
                get("/sentinel/alerts?limit=50" + ($("sentinelUnackOnly").checked ? "&unacknowledged=true" : "")),
                get("/sentinel/status")]);
            worker.textContent = st.worker ? `Worker ${st.healthy ? "healthy" : "stale"} · last run ${when(st.worker.last_run_at)}`
                : "Worker not running yet";
            watches.replaceChildren();
            if (!w.watches.length) watches.append(el("li", "No wallets watched yet."));
            for (const watch of w.watches) {
                const li = el("li");
                li.append(el("strong", `${watch.label || watch.account}`),
                    el("span", ` · ${watch.network.toUpperCase()} · ${watch.account} · checked ${when(watch.last_checked_at)}`
                        + (watch.last_error ? ` · last error: ${watch.last_error}` : "")));
                const remove = el("button", "Stop watching", "ag-link-button");
                remove.type = "button";
                remove.addEventListener("click", async () => { await post(`/sentinel/watches/${watch.id}`, undefined, "DELETE"); loadSentinel(); });
                li.append(remove);
                watches.append(li);
            }
            alerts.replaceChildren();
            if (!a.alerts.length) alerts.append(el("li", "No alerts."));
            for (const alert of a.alerts) {
                const li = el("li", undefined, alert.acknowledged_at ? "ag-alert-done" : "");
                li.append(el("span", alert.severity.toUpperCase(), `ag-risk-pill ag-risk-${alert.severity}`),
                    el("span", ` ${alert.title} · ${alert.label || alert.account} · ${when(alert.created_at)}`));
                if (!alert.acknowledged_at) {
                    const ack = el("button", "Acknowledge", "ag-link-button");
                    ack.type = "button";
                    ack.addEventListener("click", async () => { await post(`/sentinel/alerts/${alert.id}/acknowledge`); loadSentinel(); });
                    li.append(ack);
                }
                alerts.append(li);
            }
            $("sentinelMessage").textContent = `${w.watches.length} of ${w.limit} wallets watched.`;
        } catch (error) { $("sentinelMessage").textContent = error.message; }
    }

    $("sentinelForm")?.addEventListener("submit", async event => {
        event.preventDefault();
        const message = $("sentinelMessage");
        try {
            const body = { network: $("sentinelNetwork").value, account: $("sentinelAccount").value.trim(),
                label: $("sentinelLabel").value.trim(), email_alerts: $("sentinelEmail").checked };
            const hook = $("sentinelWebhook").value.trim();
            if (hook) body.webhook_url = hook;
            const created = await post("/sentinel/watches", body);
            message.textContent = created.webhook_secret
                ? `Watching. Webhook signing secret (shown once, store it now): ${created.webhook_secret}`
                : "Watching. The first check sets the baseline; alerts start from the next change.";
            event.target.reset();
            $("sentinelEmail").checked = true;
            loadSentinel();
        } catch (error) { message.textContent = error.message; }
    });
    $("sentinelUnackOnly")?.addEventListener("change", loadSentinel);

    const onView = () => {
        const target = (window.location.hash || "").slice(1);
        if (target === "chain-shield") loadScanHistory();
        if (target === "sentinel") loadSentinel();
    };
    window.addEventListener("hashchange", onView);
    onView();
})();
