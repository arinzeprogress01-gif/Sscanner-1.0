
import {
    decodeFunctionData,
    parseAbi,
    maxUint256,
    isAddress
} from "viem";

import { getNetworkClient } from "../config/blockchain.config.js";
import { checkTokenSecurity } from "./token-security.service.js";

const APPROVAL_ABI = parseAbi([
    "function approve(address spender, uint256 amount) returns (bool)",
    "function increaseAllowance(address spender, uint256 addedValue) returns (bool)",
    "function decreaseAllowance(address spender, uint256 subtractedValue) returns (bool)",
    "function setApprovalForAll(address operator, bool approved)",
    "function transfer(address to, uint256 amount) returns (bool)",
    "function transferFrom(address from, address to, uint256 amount) returns (bool)"
]);

const ADDRESS_REGEX = /^0x[a-fA-F0-9]{40}$/;
const HASH_REGEX = /^0x([a-fA-F0-9]{2})*$/;

const addFinding = (findings, severity, code, message, evidence = null) => {
    findings.push({ severity, code, message, evidence });
};

const calculateRisk = (findings) => {
    const levels = findings.map((item) => item.severity);

    if (levels.includes("CRITICAL")) return "CRITICAL";
    if (levels.includes("HIGH")) return "HIGH_RISK";
    if (levels.includes("MEDIUM")) return "MEDIUM_RISK";
    if (levels.includes("LOW")) return "LOW_RISK";

    return "INSUFFICIENT_DATA";
};

export const inspectTransaction = async ({
    network,
    transaction
}) => {
    if (!network || typeof network !== "string") {
        const error = new Error("Blockchain network is required.");
        error.code = "VALIDATION_ERROR";
        throw error;
    }

    if (!transaction || typeof transaction !== "object") {
        const error = new Error("Transaction details are required.");
        error.code = "VALIDATION_ERROR";
        throw error;
    }

    const {
        from,
        to,
        data = "0x",
        value = "0"
    } = transaction;

    if (!ADDRESS_REGEX.test(to || "") || !isAddress(to)) {
        const error = new Error("A valid transaction recipient is required.");
        error.code = "VALIDATION_ERROR";
        throw error;
    }

    if (from && !ADDRESS_REGEX.test(from)) {
        const error = new Error("Invalid sender address.");
        error.code = "VALIDATION_ERROR";
        throw error;
    }

    if (typeof data !== "string" || !HASH_REGEX.test(data)) {
        const error = new Error("Invalid transaction calldata.");
        error.code = "VALIDATION_ERROR";
        throw error;
    }

    let transactionValue;

    try {
        transactionValue = BigInt(value);
        if (transactionValue < 0n) throw new Error();
    } catch {
        const error = new Error("Invalid transaction value.");
        error.code = "VALIDATION_ERROR";
        throw error;
    }

    const selected = getNetworkClient(network.toLowerCase());
    const { client, chainId } = selected;

    if (
        transaction.chainId !== undefined &&
        Number(transaction.chainId) !== chainId
    ) {
        const error = new Error("Transaction chain does not match selected network.");
        error.code = "CHAIN_MISMATCH";
        throw error;
    }

    const findings = [];
    const analysis = {
        network: network.toLowerCase(),
        chainId,
        from: from || null,
        to,
        value: transactionValue.toString(),
        operation: data === "0x" ? "NATIVE_TRANSFER" : "UNKNOWN_CONTRACT_CALL",
        decodedFunction: null,
        approval: null,
        targetContract: null,
        spenderContract: null,
        tokenSecurity: null,
        simulation: {
            status: "NOT_PERFORMED",
            message: "Simulation was not performed."
        }
    };

    // Inspect the recipient contract.
    let targetCode = null;

    try {
        targetCode = await client.getBytecode({ address: to });
        analysis.targetContract = {
            exists: Boolean(targetCode && targetCode !== "0x"),
            address: to
        };
    } catch {
        analysis.targetContract = {
            exists: null,
            address: to,
            status: "LOOKUP_FAILED"
        };
    }

    if (data !== "0x") {
        if (targetCode === "0x" || targetCode === undefined) {
            addFinding(
                findings,
                "MEDIUM",
                "TARGET_CONTRACT_UNCONFIRMED",
                "The transaction target could not be confirmed as a deployed contract."
            );
        }

        try {
            const decoded = decodeFunctionData({
                abi: APPROVAL_ABI,
                data
            });

            analysis.decodedFunction = decoded.functionName;
            analysis.operation = decoded.functionName.toUpperCase();

            if (
                decoded.functionName === "approve" ||
                decoded.functionName === "increaseAllowance"
            ) {
                const [spender, amount] = decoded.args;
                const isUnlimited = amount >= maxUint256 / 2n;

                analysis.approval = {
                    type: decoded.functionName,
                    token: to,
                    spender,
                    amount: amount.toString(),
                    unlimited: isUnlimited
                };

                if (isUnlimited) {
                    addFinding(
                        findings,
                        "HIGH",
                        "UNLIMITED_TOKEN_APPROVAL",
                        "This transaction grants an unlimited or near-unlimited token allowance.",
                        { token: to, spender, amount: amount.toString() }
                    );
                } else if (amount > 0n) {
                    addFinding(
                        findings,
                        "MEDIUM",
                        "TOKEN_APPROVAL",
                        "This transaction grants a token allowance to another address.",
                        { token: to, spender, amount: amount.toString() }
                    );
                }

                try {
                    const spenderCode = await client.getBytecode({
                        address: spender
                    });

                    const spenderExists = Boolean(
                        spenderCode && spenderCode !== "0x"
                    );

                    analysis.spenderContract = {
                        address: spender,
                        exists: spenderExists
                    };

                    if (!spenderExists && amount > 0n) {
                        addFinding(
                            findings,
                            "HIGH",
                            "APPROVAL_TO_NON_CONTRACT",
                            "The approval spender does not appear to have deployed contract code.",
                            { spender }
                        );
                    }
                } catch {
                    analysis.spenderContract = {
                        address: spender,
                        exists: null,
                        status: "LOOKUP_FAILED"
                    };
                }

                // Reuse the existing GoPlus integration.
                try {
                    analysis.tokenSecurity = await checkTokenSecurity({
                        network: network.toLowerCase(),
                        tokenAddress: to
                    });

                    const security = analysis.tokenSecurity;

                    if (security.status === "RISK_DETECTED") {
                        const criticalFlags = [
                            "is_honeypot",
                            "hidden_owner",
                            "can_take_back_ownership",
                            "selfdestruct"
                        ];

                        const critical = security.riskFlags.some(
                            (flag) => criticalFlags.includes(flag)
                        );

                        addFinding(
                            findings,
                            critical ? "CRITICAL" : "HIGH",
                            "TOKEN_SECURITY_RISKS",
                            "GoPlus identified security risk indicators for this token.",
                            { riskFlags: security.riskFlags }
                        );
                    } else if (
                        security.status === "NO_DATA" ||
                        security.status === "PARTIAL_DATA"
                    ) {
                        addFinding(
                            findings,
                            "MEDIUM",
                            "TOKEN_SECURITY_DATA_INCOMPLETE",
                            "Token security information is missing or incomplete. Safety cannot be confirmed.",
                            { status: security.status }
                        );
                    }
                } catch (error) {
                    analysis.tokenSecurity = {
                        status: "UNAVAILABLE",
                        message: error.message
                    };

                    addFinding(
                        findings,
                        "MEDIUM",
                        "TOKEN_SECURITY_UNAVAILABLE",
                        "The external token security check could not be completed."
                    );
                }
            }

            if (
                decoded.functionName === "setApprovalForAll" &&
                decoded.args[1] === true
            ) {
                analysis.approval = {
                    type: "setApprovalForAll",
                    token: to,
                    spender: decoded.args[0],
                    unlimited: true
                };

                addFinding(
                    findings,
                    "HIGH",
                    "NFT_OPERATOR_APPROVAL",
                    "This transaction grants another address permission to manage all applicable NFTs.",
                    { operator: decoded.args[0] }
                );
            }
        } catch {
            addFinding(
                findings,
                "MEDIUM",
                "UNKNOWN_TRANSACTION_METHOD",
                "The transaction method could not be decoded. Its effects are not fully understood."
            );
        }
    }

    // A successful simulation is not proof of safety.
    try {
        await client.call({
            account: from || undefined,
            to,
            data,
            value: transactionValue
        });

        analysis.simulation = {
            status: "SUCCESS",
            message: "The transaction executed successfully in an RPC simulation. This does not guarantee safety."
        };
    } catch (error) {
        analysis.simulation = {
            status: "REVERTED_OR_UNAVAILABLE",
            message: error.shortMessage || error.message || "Simulation failed."
        };

        addFinding(
            findings,
            "MEDIUM",
            "SIMULATION_FAILED",
            "The transaction simulation failed or could not be completed."
        );
    }

    if (findings.length === 0) {
        addFinding(
            findings,
            "LOW",
            "NO_KNOWN_RISK_DETECTED",
            "No known risk indicators were detected by the checks performed. This is not a guarantee of safety."
        );
    }

    const riskLevel = calculateRisk(findings);

    return {
        riskLevel,
        decision: ["CRITICAL", "HIGH_RISK"].includes(riskLevel)
            ? "DO_NOT_SIGN"
            : riskLevel === "MEDIUM_RISK"
                ? "REVIEW_BEFORE_SIGNING"
                : "REVIEW",
        analysis,
        findings,
        disclaimer: "Sign Guard performs pre-signing analysis. It cannot guarantee that a transaction is safe or prevent signing requests initiated outside the SafeSign-controlled signing flow."
    };
};
