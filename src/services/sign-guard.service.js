
import {
    decodeFunctionData,
    parseAbi,
    maxUint256,
    isAddress,
    getAddress
} from "viem";

import { getNetworkClient } from "../config/blockchain.config.js";

import {
    checkTokenSecurity,
    checkAddressSecurity,
    simulateTransactionWithGoPlus
} from "./token-security.service.js";

const TRANSACTION_ABI = parseAbi([
    "function approve(address spender, uint256 amount) returns (bool)",
    "function increaseAllowance(address spender, uint256 addedValue) returns (bool)",
    "function decreaseAllowance(address spender, uint256 subtractedValue) returns (bool)",
    "function setApprovalForAll(address operator, bool approved)",
    "function transfer(address to, uint256 amount) returns (bool)",
    "function transferFrom(address from, address to, uint256 amount) returns (bool)",
    "function safeTransferFrom(address from, address to, uint256 tokenId)",
    "function safeTransferFrom(address from, address to, uint256 tokenId, bytes data)",
    "function safeTransferFrom(address from, address to, uint256 id, uint256 amount, bytes data)"
]);

const ADDRESS_REGEX = /^0x[a-fA-F0-9]{40}$/;
const DATA_REGEX = /^0x([a-fA-F0-9]{2})*$/;

const addFinding = (
    findings,
    severity,
    code,
    message,
    evidence = null
) => {
    findings.push({
        severity,
        code,
        message,
        evidence
    });
};

const calculateRisk = (findings) => {
    const levels = findings.map((item) => item.severity);

    if (levels.includes("CRITICAL")) return "CRITICAL";
    if (levels.includes("HIGH")) return "HIGH_RISK";
    if (levels.includes("MEDIUM")) return "MEDIUM_RISK";
    if (levels.includes("LOW")) return "LOW_RISK";

    return "INSUFFICIENT_DATA";
};

const normalizeAddress = (address) => {
    if (
        !address ||
        typeof address !== "string" ||
        !ADDRESS_REGEX.test(address) ||
        !isAddress(address, { strict: false })
    ) {
        return null;
    }

    try {
        return getAddress(address.toLowerCase());
    } catch {
        return null;
    }
};

const inspectTokenSecurity = async (
    network,
    tokenAddress,
    analysis,
    findings
) => {
    try {
        const security = await checkTokenSecurity({
            network,
            tokenAddress
        });

        if (!security || typeof security !== "object") {
            throw new Error("Invalid token security response.");
        }

        analysis.tokenSecurity = security;

        const authenticityStatus = security.authenticity?.status;

        if (
            ["KNOWN_FRAUDULENT", "FRAUDULENT"].includes(
                authenticityStatus
            )
        ) {
            addFinding(
                findings,
                "CRITICAL",
                "KNOWN_FRAUDULENT_TOKEN",
                "This token is listed in SafeSign's known fraudulent token registry.",
                {
                    authenticity: security.authenticity
                }
            );
        }

        if (security.status === "RISK_DETECTED") {
            const flags = Array.isArray(security.riskFlags)
                ? security.riskFlags
                : [];

            const criticalFlags = [
                "is_honeypot",
                "hidden_owner",
                "can_take_back_ownership",
                "selfdestruct",
                "cannot_sell_all"
            ];

            const critical = flags.some((flag) =>
                criticalFlags.includes(flag)
            );

            addFinding(
                findings,
                critical ? "CRITICAL" : "HIGH",
                "TOKEN_SECURITY_RISKS",
                "GoPlus identified potentially dangerous token characteristics.",
                {
                    riskFlags: flags,
                    authenticity: security.authenticity ?? null
                }
            );

            return;
        }

        if (
            ["NO_DATA", "PARTIAL_DATA", "UNAVAILABLE"].includes(
                security.status
            )
        ) {
            addFinding(
                findings,
                "MEDIUM",
                "TOKEN_SECURITY_DATA_INCOMPLETE",
                "Token security information is missing or incomplete. Safety cannot be confirmed.",
                {
                    status: security.status,
                    authenticity: security.authenticity ?? null
                }
            );
        }
    } catch {
        analysis.tokenSecurity = {
            status: "UNAVAILABLE"
        };

        addFinding(
            findings,
            "MEDIUM",
            "TOKEN_SECURITY_UNAVAILABLE",
            "The external token security provider could not complete its inspection."
        );
    }
};

const inspectAddress = async (network, address) => {
    try {
        const result = await checkAddressSecurity({
            network,
            address
        });

        if (!result || typeof result !== "object") {
            throw new Error("Invalid address security response.");
        }

        return {
            ...result,
            address: result.address || address,
            status: typeof result.status === "string"
                ? result.status
                : "UNAVAILABLE",
            riskFlags: Array.isArray(result.riskFlags)
                ? result.riskFlags
                : []
        };
    } catch {
        return {
            success: false,
            address,
            status: "UNAVAILABLE",
            riskDetected: null,
            riskFlags: [],
            message: "Address screening could not be completed."
        };
    }
};

export const inspectTransaction = async ({ network, transaction }) => {
    // 1. Validate request.
    if (!network || typeof network !== "string") {
        const error = new Error("Blockchain network is required.");
        error.code = "VALIDATION_ERROR";
        throw error;
    }

    if (
        !transaction ||
        typeof transaction !== "object" ||
        Array.isArray(transaction)
    ) {
        const error = new Error("Transaction details are required.");
        error.code = "VALIDATION_ERROR";
        throw error;
    }

    const normalizedNetwork = network.toLowerCase();

    const from = transaction.from
        ? normalizeAddress(transaction.from)
        : null;

    const to = normalizeAddress(transaction.to);

    const data = transaction.data ?? "0x";
    const value = transaction.value ?? "0";

    if (!to) {
        const error = new Error("A valid transaction recipient is required.");
        error.code = "VALIDATION_ERROR";
        throw error;
    }

    if (transaction.from && !from) {
        const error = new Error("Invalid sender address.");
        error.code = "VALIDATION_ERROR";
        throw error;
    }

    if (typeof data !== "string" || !DATA_REGEX.test(data)) {
        const error = new Error("Invalid transaction calldata.");
        error.code = "VALIDATION_ERROR";
        throw error;
    }

    let transactionValue;

    try {
        transactionValue = BigInt(value);

        if (transactionValue < 0n) {
            throw new Error();
        }
    } catch {
        const error = new Error("Invalid transaction value.");
        error.code = "VALIDATION_ERROR";
        throw error;
    }

    // 2. Resolve selected blockchain.
    const selected = getNetworkClient(normalizedNetwork);

    if (!selected?.client || typeof selected.chainId !== "number") {
        throw new Error("Selected network client is unavailable.");
    }

    const { client, chainId } = selected;

    if (
        transaction.chainId !== undefined &&
        Number(transaction.chainId) !== chainId
    ) {
        const error = new Error(
            "Transaction chain does not match selected network."
        );
        error.code = "CHAIN_MISMATCH";
        throw error;
    }

    const findings = [];

    const analysis = {
        network: normalizedNetwork,
        chainId,
        from,
        to,
        value: transactionValue.toString(),

        operation:
            data === "0x"
                ? "NATIVE_TRANSFER"
                : "UNKNOWN_CONTRACT_CALL",

        decodedFunction: null,
        decodedParameters: null,

        approval: null,
        targetContract: null,
        spenderContract: null,

        tokenSecurity: null,
        addressSecurity: [],

        rpcSimulation: {
            status: "NOT_PERFORMED",
            message: "RPC execution check has not been performed."
        },

        goPlusSimulation: {
            status: "NOT_PERFORMED",
            message: "GoPlus simulation has not been performed."
        },

        tenderlySimulation: {
            status: "DISABLED",
            provider: "Tenderly",
            message:
                "Tenderly integration is temporarily disabled while API access is pending. Other Sign Guard checks remain active."
        }
    };

    // 3. Inspect target contract.
    try {
        const targetCode = await client.getBytecode({
            address: to
        });

        const contractExists = Boolean(
            targetCode && targetCode !== "0x"
        );

        analysis.targetContract = {
            address: to,
            exists: contractExists,
            status: "CHECKED"
        };

        if (data !== "0x" && !contractExists) {
            addFinding(
                findings,
                "HIGH",
                "TARGET_CONTRACT_NOT_DEPLOYED",
                "This transaction contains contract calldata, but no deployed contract code was found at the recipient."
            );
        }
    } catch {
        analysis.targetContract = {
            address: to,
            exists: null,
            status: "LOOKUP_FAILED"
        };

        addFinding(
            findings,
            "MEDIUM",
            "TARGET_CONTRACT_LOOKUP_FAILED",
            "The target contract could not be checked through the selected RPC."
        );
    }

    // 4. Decode supported transaction methods.
    let decoded = null;

    if (data !== "0x") {
        try {
            decoded = decodeFunctionData({
                abi: TRANSACTION_ABI,
                data
            });

            analysis.decodedFunction = decoded.functionName;

            analysis.decodedParameters = decoded.args.map((arg) =>
                typeof arg === "bigint" ? arg.toString() : arg
            );

            analysis.operation = decoded.functionName.toUpperCase();
        } catch {
            addFinding(
                findings,
                "MEDIUM",
                "UNKNOWN_TRANSACTION_METHOD",
                "The transaction method is not supported by the current decoder. Its effects cannot be fully established."
            );
        }
    }

    // 5. Inspect approvals, operators and token transfers.
    let shouldCheckToken = false;

    if (decoded) {
        const { functionName, args } = decoded;

        if (
            functionName === "approve" ||
            functionName === "increaseAllowance" ||
            functionName === "decreaseAllowance"
        ) {
            const [spender, amount] = args;

            shouldCheckToken = true;

            const unlimited =
                functionName !== "decreaseAllowance" &&
                amount >= maxUint256 / 2n;

            analysis.approval = {
                type: functionName,
                token: to,
                spender,
                amount: amount.toString(),
                unlimited
            };

            if (unlimited) {
                addFinding(
                    findings,
                    "HIGH",
                    "UNLIMITED_TOKEN_APPROVAL",
                    "This transaction grants an unlimited or near-unlimited token allowance.",
                    {
                        token: to,
                        spender,
                        amount: amount.toString()
                    }
                );
            } else if (
                functionName !== "decreaseAllowance" &&
                amount > 0n
            ) {
                addFinding(
                    findings,
                    "MEDIUM",
                    "TOKEN_APPROVAL",
                    "This transaction grants another address permission to spend tokens.",
                    {
                        token: to,
                        spender,
                        amount: amount.toString()
                    }
                );
            }

            if (functionName !== "decreaseAllowance") {
                try {
                    const spenderCode = await client.getBytecode({
                        address: spender
                    });

                    const spenderExists = Boolean(
                        spenderCode && spenderCode !== "0x"
                    );

                    analysis.spenderContract = {
                        address: spender,
                        exists: spenderExists,
                        status: "CHECKED"
                    };

                    if (!spenderExists && amount > 0n) {
                        addFinding(
                            findings,
                            "MEDIUM",
                            "APPROVAL_TO_NON_CONTRACT",
                            "The approval spender has no deployed contract code. Verify that this is the intended spender.",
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
            }
        }

        if (functionName === "setApprovalForAll") {
            const [operator, approved] = args;

            shouldCheckToken = true;

            analysis.approval = {
                type: functionName,
                token: to,
                spender: operator,
                approved,
                unlimited: approved
            };

            if (approved) {
                addFinding(
                    findings,
                    "HIGH",
                    "NFT_OPERATOR_APPROVAL",
                    "This transaction gives another address permission to manage all applicable NFTs.",
                    { operator }
                );
            }
        }

        if (
            functionName === "transfer" ||
            functionName === "transferFrom" ||
            functionName === "safeTransferFrom"
        ) {
            shouldCheckToken = true;

            const recipient =
                functionName === "transfer"
                    ? args[0]
                    : args[1];

            addFinding(
                findings,
                "LOW",
                "TOKEN_TRANSFER_DETECTED",
                "A token transfer operation was decoded. Confirm the recipient and amount before proceeding.",
                {
                    method: functionName,
                    recipient
                }
            );
        }
    }

    // 6. Inspect token contract.
    if (shouldCheckToken) {
        await inspectTokenSecurity(
            normalizedNetwork,
            to,
            analysis,
            findings
        );
    }

    // 7. Basic RPC execution check.
    try {
        await client.call({
            account: from || undefined,
            to,
            data,
            value: transactionValue
        });

        analysis.rpcSimulation = {
            status: "SUCCESS",
            provider: "Selected network RPC",
            message:
                "The RPC execution check succeeded. This is not a complete state-diff simulation and does not guarantee transaction safety."
        };
    } catch (error) {
        analysis.rpcSimulation = {
            status: "REVERTED_OR_UNAVAILABLE",
            provider: "Selected network RPC",
            message:
                error?.shortMessage ||
                error?.message ||
                "Execution check failed."
        };

        addFinding(
            findings,
            "MEDIUM",
            "RPC_SIMULATION_FAILED",
            "The RPC execution check failed or could not be completed. The cause may be a revert, missing state, insufficient balance or unavailable RPC."
        );
    }

    // 8. Screen relevant addresses.
    const addressesToCheck = new Set([to]);

    if (analysis.approval?.spender) {
        addressesToCheck.add(analysis.approval.spender);
    }

    if (decoded) {
        const { functionName, args } = decoded;

        if (functionName === "transfer") {
            addressesToCheck.add(args[0]);
        }

        if (
            functionName === "transferFrom" ||
            functionName === "safeTransferFrom"
        ) {
            addressesToCheck.add(args[1]);
        }
    }

    const uniqueAddresses = [
        ...new Set(
            [...addressesToCheck]
                .map(normalizeAddress)
                .filter(Boolean)
        )
    ];

    const addressChecks = await Promise.all(
        uniqueAddresses.map((address) =>
            inspectAddress(normalizedNetwork, address)
        )
    );

    analysis.addressSecurity = addressChecks;

    for (const result of addressChecks) {
        if (result.status === "RISK_DETECTED") {
            addFinding(
                findings,
                "HIGH",
                "MALICIOUS_ADDRESS_DETECTED",
                "GoPlus identified potentially malicious activity associated with an address.",
                {
                    address: result.address,
                    riskFlags: result.riskFlags
                }
            );
        } else if (
            [
                "NO_DATA",
                "UNAVAILABLE",
                "NO_RISK_FLAGS_RETURNED"
            ].includes(result.status) === false
        ) {
            addFinding(
                findings,
                "MEDIUM",
                "ADDRESS_SCREENING_INCOMPLETE",
                "One or more relevant addresses could not be fully screened.",
                {
                    address: result.address,
                    status: result.status
                }
            );
        } else if (
            ["NO_DATA", "UNAVAILABLE"].includes(result.status)
        ) {
            addFinding(
                findings,
                "MEDIUM",
                "ADDRESS_SCREENING_INCOMPLETE",
                "One or more relevant addresses could not be fully screened.",
                {
                    address: result.address,
                    status: result.status
                }
            );
        }
    }

    // 9. Independent GoPlus transaction simulation.
    if (from) {
        try {
            const simulation = await simulateTransactionWithGoPlus({
                network: normalizedNetwork,
                transaction: {
                    from,
                    to,
                    data,
                    value: transactionValue.toString(),
                    gas: transaction.gas,
                    gasPrice: transaction.gasPrice,
                    maxFeePerGas: transaction.maxFeePerGas,
                    maxPriorityFeePerGas:
                        transaction.maxPriorityFeePerGas,
                    nonce: transaction.nonce,
                    accessList: transaction.accessList
                }
            });

            analysis.goPlusSimulation =
                simulation && typeof simulation === "object"
                    ? simulation
                    : {
                        status: "UNAVAILABLE",
                        provider: "GoPlus",
                        message: "GoPlus returned an invalid simulation response."
                    };

            if (
                [
                    "UNAVAILABLE",
                    "INSUFFICIENT_INPUT"
                ].includes(analysis.goPlusSimulation.status)
            ) {
                addFinding(
                    findings,
                    "MEDIUM",
                    "GOPLUS_SIMULATION_INCOMPLETE",
                    "GoPlus transaction simulation could not be completed.",
                    {
                        status: analysis.goPlusSimulation.status
                    }
                );
            }
        } catch {
            analysis.goPlusSimulation = {
                status: "UNAVAILABLE",
                provider: "GoPlus",
                message: "GoPlus transaction simulation request failed."
            };

            addFinding(
                findings,
                "MEDIUM",
                "GOPLUS_SIMULATION_UNAVAILABLE",
                "The independent GoPlus simulation could not be completed."
            );
        }
    } else {
        analysis.goPlusSimulation = {
            status: "INSUFFICIENT_INPUT",
            provider: "GoPlus",
            message:
                "A sender address is required for independent transaction simulation."
        };
    }

    // 10. Tenderly remains intentionally disabled.

    // 11. Avoid presenting an empty findings list as a safety guarantee.
    if (findings.length === 0) {
        addFinding(
            findings,
            "LOW",
            "NO_KNOWN_RISK_DETECTED",
            "No known risk indicators were detected by the checks performed. This is not a guarantee of safety."
        );
    }

    // 12. Calculate overall assessment.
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

        disclaimer:
            "Sign Guard performs transaction decoding, contract existence checks, token and address security screening, and available execution checks. Results depend on supported transaction methods, provider coverage and current blockchain state. It cannot guarantee safety or intercept transactions initiated outside the SafeSign-controlled signing flow."
    };
};
