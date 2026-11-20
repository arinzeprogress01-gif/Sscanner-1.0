
import { createHash } from "crypto";
import { getError } from "../utils/transaction.utils.js";
import { getTokenAuthenticity } from "../config/blockchain.config.js";

const GOPLUS_BASE_URL = "https://api.gopluslabs.io/api/v1";

const NETWORK_IDS = {
    ethereum: 1,
    base: 8453,
    arbitrum: 42161,
    polygon: 137,
    op_mainnet: 10,
    robinhood: 4663,
    world_chain: 480,
};

const ADDRESS_REGEX = /^0x[a-fA-F0-9]{40}$/;

const TOKEN_CACHE_DURATION = 50 * 60 * 1000;

let cachedAccessToken = null;
let tokenExpiresAt = 0;

class GoPlusError extends Error {
    constructor(message, status = 502, code = "GOPLUS_ERROR") {
        super(message);
        this.name = "GoPlusError";
        this.status = status;
        this.code = code;
    }
}

const normalizeNetwork = (network) =>
    String(network || "").trim().toLowerCase();

const getChainId = (network) => {
    const normalized = normalizeNetwork(network);
    const chainId = NETWORK_IDS[normalized];

    if (!chainId) {
        throw getError(
            `Unsupported network: ${network}. Supported networks are Ethereum, Base, Arbitrum, Polygon, Optimism, Robinhood Chain and World Chain.`,
            "UNSUPPORTED_NETWORK"
        );
    }

    return chainId;
};

const validateAddress = (address, fieldName = "Address") => {
    if (
        typeof address !== "string" ||
        !ADDRESS_REGEX.test(address.trim())
    ) {
        throw getError(
            `${fieldName} must be a valid EVM address.`,
            "INVALID_ADDRESS"
        );
    }

    return address.trim().toLowerCase();
};

const readJsonSafely = async (response) => {
    try {
        return await response.json();
    } catch {
        throw new GoPlusError(
            "The GoPlus security service returned an invalid response. Please try again.",
            502,
            "INVALID_GOPLUS_RESPONSE"
        );
    }
};

const getGoPlusMessage = (data) => {
    if (typeof data?.message === "string" && data.message.trim()) {
        return data.message.trim();
    }

    return "The GoPlus security service could not complete the request.";
};

/**
 * Obtain and cache a GoPlus access token.
 */
export const getGoPlusAccessToken = async () => {
    const now = Date.now();

    if (cachedAccessToken && now < tokenExpiresAt) {
        return cachedAccessToken;
    }

    const appKey = process.env.GOPLUS_API_KEY;
    const appSecret = process.env.GOPLUS_API_SECRET;

    if (!appKey || !appSecret) {
        throw new GoPlusError(
            "GoPlus API credentials are not configured on the backend.",
            503,
            "GOPLUS_CREDENTIALS_MISSING"
        );
    }

    const time = Math.floor(Date.now() / 1000).toString();

    const sign = createHash("sha1")
        .update(`${appKey}${time}${appSecret}`)
        .digest("hex");

    let response;

    try {
        response = await fetch(`${GOPLUS_BASE_URL}/token`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
            },
            body: JSON.stringify({
                app_key: appKey,
                time,
                sign,
            }),
            signal: AbortSignal.timeout(15000),
        });
    } catch (error) {
        throw new GoPlusError(
            "Unable to connect to GoPlus authentication. Please try again shortly.",
            503,
            "GOPLUS_AUTH_CONNECTION_FAILED"
        );
    }

    const data = await readJsonSafely(response);

    if (!response.ok || Number(data?.code) !== 1) {
        throw new GoPlusError(
            getGoPlusMessage(data),
            response.status || 502,
            "GOPLUS_AUTH_FAILED"
        );
    }

    const accessToken = data?.result?.access_token;

    if (
        typeof accessToken !== "string" ||
        !accessToken.trim()
    ) {
        console.error("GoPlus authentication response:", {
            code: data?.code,
            message: data?.message,
            resultKeys: Object.keys(data?.result || {}),
        });

        throw new GoPlusError(
            data?.message ||
            "GoPlus authentication did not return a valid access token.",
            502,
            "GOPLUS_ACCESS_TOKEN_MISSING"
        );
    }

    cachedAccessToken = accessToken;

    const expiresIn = Number(data?.result?.expires_in);

    tokenExpiresAt = Date.now() +
        (
            Number.isFinite(expiresIn) && expiresIn > 60
                ? expiresIn - 60
                : 3000
        ) * 1000;

    return cachedAccessToken;
};

/**
 * Centralized GoPlus API request handler.
 */
const goPlusRequest = async (url, options = {}) => {
    let accessToken = await getGoPlusAccessToken();

    const makeRequest = async (token) => {
        return fetch(url, {
            ...options,
            headers: {
                Accept: "application/json",
                ...(options.headers || {}),
                Authorization: token,
            },
            signal: AbortSignal.timeout(20000),
        });
    };

    let response;

    try {
        response = await makeRequest(accessToken);
    } catch (error) {
        if (error instanceof GoPlusError) {
            throw error;
        }

        throw new GoPlusError(
            "The GoPlus security service is temporarily unreachable.",
            503,
            "GOPLUS_CONNECTION_FAILED"
        );
    }

    // Refresh the access token once if GoPlus rejects it.
    if (response.status === 401) {
        cachedAccessToken = null;
        tokenExpiresAt = 0;

        accessToken = await getGoPlusAccessToken();

        try {
            response = await makeRequest(accessToken);
        } catch {
            throw new GoPlusError(
                "Unable to reconnect to GoPlus after refreshing authentication.",
                503,
                "GOPLUS_REAUTHENTICATION_FAILED"
            );
        }
    }

    const data = await readJsonSafely(response);

    if (!response.ok) {
        throw new GoPlusError(
            getGoPlusMessage(data),
            response.status || 502,
            "GOPLUS_REQUEST_FAILED"
        );
    }

    return data;
};

/**
 * Normalize GoPlus API errors into useful security statuses.
 */
const getUnavailableResult = ({
    network,
    chainId,
    tokenAddress,
    message,
    code = "GOPLUS_UNAVAILABLE",
}) => ({
    success: false,
    status: "UNAVAILABLE",
    network,
    chainId,
    tokenAddress,
    riskLevel: "UNKNOWN",
    message,
    explanation:
        "SafeSign could not complete the security assessment because the external security provider was unavailable.",
    recommendation:
        "Do not treat this token as verified or safe. Retry the security check later.",
    riskFlags: [],
    securityData: null,
    provider: "GoPlus",
    errorCode: code,
});

/**
 * Extract security indicators from GoPlus token data.
 */
const extractTokenRiskFlags = (data = {}) => {
    const flags = [];

    const riskFields = {
        is_honeypot: "Potential honeypot detected",
        is_mintable: "Token may allow additional minting",
        owner_change_balance: "Owner may be able to change balances",
        hidden_owner: "Hidden owner privileges detected",
        can_take_back_ownership: "Ownership may be reclaimable",
        owner_can_change_balance: "Owner may be able to manipulate balances",
        selfdestruct: "Contract contains self-destruct capability",
        external_call: "Contract contains external call functionality",
        is_blacklisted: "Blacklist functionality detected",
        is_whitelisted: "Whitelist restrictions detected",
        is_proxy: "Token uses proxy contract architecture",
        is_anti_whale: "Anti-whale restrictions detected",
        trading_cooldown: "Trading cooldown restrictions detected",
        transfer_pausable: "Transfers may be paused",
        cannot_buy: "Buying may be restricted",
        cannot_sell_all: "Selling may be restricted",
        slippage_modifiable: "Transaction slippage may be modifiable",
        personal_slippage_modifiable:
            "Individual transaction slippage may be modifiable",
        owner_change_balance_enabled:
            "Owner balance modification capability detected",
    };

    for (const [field, description] of Object.entries(riskFields)) {
        const value = data[field];

        if (
            value === "1" ||
            value === 1 ||
            value === true
        ) {
            flags.push({
                code: field.toUpperCase(),
                description,
                severity: [
                    "is_honeypot",
                    "cannot_sell_all",
                    "owner_change_balance",
                    "owner_can_change_balance",
                    "hidden_owner",
                    "selfdestruct",
                ].includes(field)
                    ? "HIGH"
                    : "MEDIUM",
            });
        }
    }

    if (
        data.is_open_source === "0" ||
        data.is_open_source === 0
    ) {
        flags.push({
            code: "NOT_OPEN_SOURCE",
            description: "Token contract source code is not verified.",
            severity: "MEDIUM",
        });
    }

    const buyTax = Number(data.buy_tax);
    const sellTax = Number(data.sell_tax);

    if (Number.isFinite(buyTax) && buyTax >= 0.1) {
        flags.push({
            code: "HIGH_BUY_TAX",
            description: `High buy tax detected: ${buyTax * 100}%`,
            severity: "HIGH",
        });
    }

    if (Number.isFinite(sellTax) && sellTax >= 0.1) {
        flags.push({
            code: "HIGH_SELL_TAX",
            description: `High sell tax detected: ${sellTax * 100}%`,
            severity: "HIGH",
        });
    }

    return flags;
};

const getRiskLevel = (flags = []) => {
    if (flags.some((flag) => flag.severity === "HIGH")) {
        return "HIGH";
    }

    if (flags.some((flag) => flag.severity === "MEDIUM")) {
        return "MEDIUM";
    }

    if (flags.length > 0) {
        return "LOW";
    }

    return "NO_FLAGS_DETECTED";
};

/**
 * Check token authenticity and security using GoPlus.
 */
export const checkTokenSecurity = async ({
    network,
    tokenAddress,
}) => {
    const normalizedNetwork = normalizeNetwork(network);
    const chainId = getChainId(normalizedNetwork);
    const address = validateAddress(tokenAddress, "Token address");

    let authenticity = null;

    try {
        authenticity = await getTokenAuthenticity(
            normalizedNetwork,
            address
        );
    } catch (error) {
        // Authenticity registry failure must not be interpreted as a fake token.
        authenticity = {
            status: "UNVERIFIABLE",
            message: "SafeSign could not verify this token against its trusted token registry.",
        };
    }

    const baseResult = {
        success: true,
        network: normalizedNetwork,
        chainId,
        tokenAddress: address,
        authenticity,
        provider: "GoPlus",
    };

    let data;

    try {
        const url = new URL(
            `${GOPLUS_BASE_URL}/token_security/${chainId}`
        );

        url.searchParams.set("contract_addresses", address);

        const response = await goPlusRequest(url.toString());

        if (Number(response?.code) === 2021) {
            return {
                ...baseResult,
                status: "NO_DATA",
                riskLevel: "UNKNOWN",
                message: "No token security record was returned for this contract.",
                explanation:
                    "GoPlus does not currently have a security profile for this token on the selected network. This does not mean the token is safe or malicious.",
                recommendation:
                    "Treat this token as UNVERIFIED. Confirm its contract address through the project's official channels and do not rely on its name or symbol.",
                riskFlags: [],
                securityData: null,
            };
        }

        if (Number(response?.code) !== 1) {
            return getUnavailableResult({
                network: normalizedNetwork,
                chainId,
                tokenAddress: address,
                message: getGoPlusMessage(response),
                code: "GOPLUS_TOKEN_CHECK_FAILED",
            });
        }

        const result = response?.result;

        if (!result || typeof result !== "object") {
            return {
                ...baseResult,
                status: "NO_DATA",
                riskLevel: "UNKNOWN",
                message: "GoPlus returned no security profile for this token.",
                explanation:
                    "The contract could not be assessed using the available GoPlus token database.",
                recommendation:
                    "Treat this token as UNVERIFIED until independent verification is available.",
                riskFlags: [],
                securityData: null,
            };
        }

        const tokenData =
            result[address] ||
            result[address.toLowerCase()] ||
            Object.values(result)[0];

        if (!tokenData || typeof tokenData !== "object") {
            return {
                ...baseResult,
                status: "NO_DATA",
                riskLevel: "UNKNOWN",
                message: "No security information was found for the supplied contract address.",
                explanation:
                    "The provider did not return a matching token security record.",
                recommendation:
                    "Verify the contract address and treat this token as UNVERIFIED.",
                riskFlags: [],
                securityData: null,
            };
        }

        const riskFlags = extractTokenRiskFlags(tokenData);
        const riskLevel = getRiskLevel(riskFlags);

        const authenticityStatus = String(
            authenticity?.status || ""
        ).toUpperCase();

        const knownFraud =
            authenticityStatus === "FAKE" ||
            authenticityStatus === "COUNTERFEIT" ||
            authenticityStatus === "MALICIOUS" ||
            authenticityStatus === "SCAM";

        if (knownFraud) {
            riskFlags.push({
                code: "KNOWN_FAKE_OR_MALICIOUS_TOKEN",
                description:
                    authenticity?.message ||
                    "This token is identified as fake or malicious by the token authenticity registry.",
                severity: "HIGH",
            });
        }

        const finalRiskLevel = getRiskLevel(riskFlags);

        const hasMeaningfulSecurityData =
            Object.keys(tokenData).some((key) => {
                const value = tokenData[key];

                return (
                    value !== null &&
                    value !== undefined &&
                    value !== ""
                );
            });

        if (!hasMeaningfulSecurityData) {
            return {
                ...baseResult,
                status: "PARTIAL_DATA",
                riskLevel: "UNKNOWN",
                message: "The provider returned an incomplete token security profile.",
                explanation:
                    "SafeSign received a token record, but it did not contain enough meaningful security information to produce a reliable assessment.",
                recommendation:
                    "Treat this token as UNVERIFIED and perform additional checks before interacting with it.",
                riskFlags,
                securityData: tokenData,
            };
        }

        if (finalRiskLevel === "HIGH" || finalRiskLevel === "MEDIUM") {
            return {
                ...baseResult,
                status: "RISK_DETECTED",
                riskLevel: finalRiskLevel,
                message: "Potential token security risks were detected.",
                explanation:
                    "The security provider returned one or more indicators that may expose holders to malicious contract behavior or restrictive token controls.",
                recommendation:
                    "Exercise extreme caution. Review the findings and avoid interacting with the token if the risks cannot be independently explained.",
                riskFlags,
                securityData: tokenData,
            };
        }

        if (
            authenticityStatus === "UNVERIFIABLE" ||
            authenticityStatus === "UNVERIFIED"
        ) {
            return {
                ...baseResult,
                status: "PARTIAL_DATA",
                riskLevel: "UNKNOWN",
                message: "No major GoPlus risk indicators were returned, but token authenticity could not be verified.",
                explanation:
                    "The available contract scan did not identify major risk indicators. However, SafeSign could not confirm this token against its trusted token registry.",
                recommendation:
                    "Do not interpret the absence of detected flags as proof of legitimacy. Verify the contract address independently.",
                riskFlags,
                securityData: tokenData,
            };
        }

        return {
            ...baseResult,
            status: "NO_RISK_FLAGS_RETURNED",
            riskLevel: "NO_FLAGS_DETECTED",
            message: "No configured risk indicators were detected in the available token security data.",
            explanation:
                "GoPlus returned a token security profile, and SafeSign did not identify any of the configured risk indicators in that profile. This is not a guarantee that the token is safe.",
            recommendation:
                "Review the contract address and project legitimacy before approving transactions or investing.",
            riskFlags,
            securityData: tokenData,
        };
    } catch (error) {
        console.error("GoPlus token security error:", error);

        return getUnavailableResult({
            network: normalizedNetwork,
            chainId,
            tokenAddress: address,
            message:
                error?.message ||
                "The token security assessment could not be completed.",
            code: error?.code || "TOKEN_SECURITY_CHECK_FAILED",
        });
    }
};

/**
 * Extract address security indicators.
 */
const extractAddressRiskFlags = (data = {}) => {
    const flags = [];

    const riskFields = {
        cybercrime: "Address is associated with cybercrime activity",
        money_laundering: "Address is associated with money laundering",
        financial_crime: "Address is associated with financial crime",
        darkweb: "Address is associated with dark web activity",
        phishing_activities: "Address is associated with phishing activity",
        stealing_attack: "Address is associated with stealing attacks",
        sanctioned: "Address is associated with sanctions",
        mixer: "Address is associated with cryptocurrency mixing services",
        malicious_mining_activities:
            "Address is associated with malicious mining activity",
        blackmail_activities: "Address is associated with blackmail activity",
        fake_kyc: "Address is associated with fake KYC activity",
        honeypot_related_address:
            "Address is associated with honeypot activity",
        contract_address: "Address is identified as a contract address",
    };

    for (const [field, description] of Object.entries(riskFields)) {
        const value = data[field];

        if (
            value === "1" ||
            value === 1 ||
            value === true
        ) {
            flags.push({
                code: field.toUpperCase(),
                description,
                severity: [
                    "sanctioned",
                    "cybercrime",
                    "stealing_attack",
                    "phishing_activities",
                ].includes(field)
                    ? "HIGH"
                    : "MEDIUM",
            });
        }
    }

    return flags;
};

/**
 * Check wallet/address reputation using GoPlus.
 */
export const checkAddressSecurity = async ({
    network,
    address,
}) => {
    const normalizedNetwork = normalizeNetwork(network);
    const chainId = getChainId(normalizedNetwork);
    const walletAddress = validateAddress(address);

    try {
        const url = new URL(
            `${GOPLUS_BASE_URL}/address_security/${walletAddress}`
        );

        url.searchParams.set("chain_id", String(chainId));

        const response = await goPlusRequest(url.toString());

        if (Number(response?.code) !== 1) {
            return {
                success: false,
                status: "UNAVAILABLE",
                network: normalizedNetwork,
                chainId,
                address: walletAddress,
                riskLevel: "UNKNOWN",
                message: getGoPlusMessage(response),
                explanation:
                    "The address reputation provider could not complete the screening.",
                recommendation:
                    "Do not interpret an unavailable address check as a clean security result.",
                riskFlags: [],
                securityData: null,
                provider: "GoPlus",
            };
        }

        const result = response?.result;

        if (!result || typeof result !== "object") {
            return {
                success: true,
                status: "NO_DATA",
                network: normalizedNetwork,
                chainId,
                address: walletAddress,
                riskLevel: "UNKNOWN",
                message: "No address reputation record was returned.",
                explanation:
                    "GoPlus did not return reputation information for this address. No conclusion about its safety can be made from this result.",
                recommendation:
                    "Treat the address as UNVERIFIED and review its transaction history and source independently.",
                riskFlags: [],
                securityData: null,
                provider: "GoPlus",
            };
        }

        const addressData =
            result[walletAddress] ||
            result[walletAddress.toLowerCase()] ||
            Object.values(result)[0];

        if (!addressData || typeof addressData !== "object") {
            return {
                success: true,
                status: "NO_DATA",
                network: normalizedNetwork,
                chainId,
                address: walletAddress,
                riskLevel: "UNKNOWN",
                message: "No matching address security information was found.",
                explanation:
                    "The provider did not return a matching reputation record for this address.",
                recommendation:
                    "Do not assume the address is safe simply because no record was returned.",
                riskFlags: [],
                securityData: null,
                provider: "GoPlus",
            };
        }

        const riskFlags = extractAddressRiskFlags(addressData);
        const riskLevel = getRiskLevel(riskFlags);

        if (riskFlags.length > 0) {
            return {
                success: true,
                status: "RISK_DETECTED",
                network: normalizedNetwork,
                chainId,
                address: walletAddress,
                riskLevel,
                message: "Address reputation risks were detected.",
                explanation:
                    "GoPlus returned one or more reputation indicators associated with this address.",
                recommendation:
                    "Exercise caution before sending funds or interacting with this address.",
                riskFlags,
                securityData: addressData,
                provider: "GoPlus",
            };
        }

        return {
            success: true,
            status: "NO_RISK_FLAGS_RETURNED",
            network: normalizedNetwork,
            chainId,
            address: walletAddress,
            riskLevel: "NO_FLAGS_DETECTED",
            message: "No configured address reputation risk indicators were returned.",
            explanation:
                "The available address screening did not identify configured reputation risk indicators. This does not guarantee that the address is safe.",
            recommendation:
                "Continue to verify the recipient and transaction details before sending funds.",
            riskFlags: [],
            securityData: addressData,
            provider: "GoPlus",
        };
    } catch (error) {
        console.error("GoPlus address security error:", error);

        return {
            success: false,
            status: "UNAVAILABLE",
            network: normalizedNetwork,
            chainId,
            address: walletAddress,
            riskLevel: "UNKNOWN",
            message:
                error?.message ||
                "Address reputation screening could not be completed.",
            explanation:
                "The external address security provider did not complete the assessment.",
            recommendation:
                "Do not interpret this result as confirmation that the address is safe.",
            riskFlags: [],
            securityData: null,
            provider: "GoPlus",
            errorCode: error?.code || "ADDRESS_SECURITY_CHECK_FAILED",
        };
    }
};

/**
 * Simulate a transaction using GoPlus.
 */
export const simulateTransactionWithGoPlus = async ({
    network,
    transaction,
}) => {
    const normalizedNetwork = normalizeNetwork(network);
    const chainId = getChainId(normalizedNetwork);

    if (
        !transaction ||
        typeof transaction !== "object" ||
        Array.isArray(transaction)
    ) {
        return {
            success: false,
            status: "INSUFFICIENT_INPUT",
            network: normalizedNetwork,
            chainId,
            message: "A valid transaction object is required for simulation.",
            explanation:
                "SafeSign cannot simulate a transaction without transaction details.",
            recommendation:
                "Provide the sender, recipient and transaction data before requesting simulation.",
            provider: "GoPlus",
        };
    }

    const from = transaction.from
        ? validateAddress(transaction.from, "Sender address")
        : null;

    const to = transaction.to
        ? validateAddress(transaction.to, "Recipient address")
        : null;

    if (!from || !to) {
        return {
            success: false,
            status: "INSUFFICIENT_INPUT",
            network: normalizedNetwork,
            chainId,
            message: "Transaction sender and recipient addresses are required.",
            explanation:
                "The transaction does not contain enough information for GoPlus simulation.",
            recommendation:
                "Connect a wallet or provide a complete unsigned transaction.",
            provider: "GoPlus",
        };
    }

    const payload = {
        chain_id: chainId,
        from,
        to,
        data: transaction.data || "0x",
        value: transaction.value !== undefined
            ? String(transaction.value)
            : "0",
    };

    const optionalFields = {
        gas_limit: transaction.gas || transaction.gasLimit,
        gas_price: transaction.gasPrice,
        max_fee_per_gas: transaction.maxFeePerGas,
        max_priority_fee_per_gas: transaction.maxPriorityFeePerGas,
        nonce: transaction.nonce,
        access_list: transaction.accessList,
    };

    for (const [key, value] of Object.entries(optionalFields)) {
        if (value !== undefined && value !== null) {
            payload[key] = value;
        }
    }

    try {
        const response = await goPlusRequest(
            `${GOPLUS_BASE_URL}/transaction_simulation`,
            {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                },
                body: JSON.stringify(payload),
            }
        );

        if (Number(response?.code) !== 1) {
            return {
                success: false,
                status: "UNAVAILABLE",
                network: normalizedNetwork,
                chainId,
                message: getGoPlusMessage(response),
                explanation:
                    "GoPlus could not complete the transaction simulation.",
                recommendation:
                    "Do not treat an unavailable simulation as proof that the transaction will succeed or is safe.",
                simulation: null,
                provider: "GoPlus",
            };
        }

        return {
            success: true,
            status: "COMPLETED",
            network: normalizedNetwork,
            chainId,
            message: "Transaction simulation completed.",
            explanation:
                "GoPlus returned a simulation result for the supplied transaction.",
            recommendation:
                "Review the simulation output and other security findings before signing.",
            simulation: response?.result ?? null,
            provider: "GoPlus",
        };
    } catch (error) {
        console.error("GoPlus transaction simulation error:", error);

        return {
            success: false,
            status: "UNAVAILABLE",
            network: normalizedNetwork,
            chainId,
            message:
                error?.message ||
                "Transaction simulation could not be completed.",
            explanation:
                "The external simulation provider was unable to return a usable result.",
            recommendation:
                "Do not interpret a failed simulation as a successful security check.",
            simulation: null,
            provider: "GoPlus",
            errorCode: error?.code || "SIMULATION_FAILED",
        };
    }
};
