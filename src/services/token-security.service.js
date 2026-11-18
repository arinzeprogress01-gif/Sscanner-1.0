
import { createHash } from "node:crypto";
import { getError } from "../utils/transaction.utils.js";
import { getTokenAuthenticity } from "../config/blockchain.config.js";

const GOPLUS_BASE_URL = "https://api.gopluslabs.io/api/v1";

const NETWORK_CHAIN_IDS = {
    ethereum: "1",
    base: "8453",
    arbitrum: "42161",
    polygon: "137",
    op_mainnet: "10",
    robinhood: "4663",
    world_chain: "480"
};

const ADDRESS_REGEX = /^0x[a-fA-F0-9]{40}$/;

let cachedAccessToken = null;
let tokenExpiresAt = 0;

export const getGoPlusAccessToken = async () => {
    const appKey = process.env.GOPLUS_API_KEY;
    const appSecret = process.env.GOPLUS_API_SECRET;

    if (!appKey || !appSecret) {
        throw new Error("GoPlus API credentials are missing.");
    }

    if (cachedAccessToken && Date.now() < tokenExpiresAt) {
        return cachedAccessToken;
    }

    const time = Math.floor(Date.now() / 1000);
    const sign = createHash("sha1")
        .update(`${appKey}${time}${appSecret}`)
        .digest("hex");

    const response = await fetch(`${GOPLUS_BASE_URL}/token`, {
        method: "POST",
        headers: {
            "Content-Type": "application/json",
            accept: "application/json"
        },
        body: JSON.stringify({ app_key: appKey, time, sign }),
        signal: AbortSignal.timeout(15000)
    });

    const data = await response.json();

    if (!response.ok || data.code !== 1) {
        throw new Error(`GoPlus authentication failed: ${data.message || response.status}`);
    }

    const accessToken = data.result?.access_token;
    const expiresIn = Number(data.result?.expires_in);

    if (!accessToken) {
        throw new Error("GoPlus did not return an access token.");
    }

    cachedAccessToken = accessToken;
    tokenExpiresAt = Date.now() +
        (Number.isFinite(expiresIn) && expiresIn > 60 ? expiresIn - 60 : 300) * 1000;

    return cachedAccessToken;
};

const goPlusRequest = async (url, options = {}) => {
    const accessToken = await getGoPlusAccessToken();

    const response = await fetch(url, {
        ...options,
        headers: {
            accept: "application/json",
            ...(options.body ? { "Content-Type": "application/json" } : {}),
            Authorization: `Bearer ${accessToken}`,
            ...options.headers
        },
        signal: AbortSignal.timeout(20000)
    });

    const data = await response.json();

    if (response.status === 401) {
        cachedAccessToken = null;
        tokenExpiresAt = 0;
    }

    if (!response.ok) {
        const error = new Error(
            `GoPlus request failed: ${data.message || response.status}`
        );
        error.code = "GOPLUS_API_ERROR";
        error.status = response.status;
        throw error;
    }

    return data;
};

const getChainId = (network) => {
    const chainId = NETWORK_CHAIN_IDS[network?.toLowerCase()];

    if (!chainId) {
        throw getError(`Unsupported network: ${network}`, "UNSUPPORTED_NETWORK");
    }

    return chainId;
};

const validateAddress = (address, label = "address") => {
    if (!address || !ADDRESS_REGEX.test(address)) {
        throw getError(`A valid ${label} is required.`, "VALIDATION_ERROR");
    }

    return address.toLowerCase();
};

// TOKEN SECURITY — all seven supported networks.
export const checkTokenSecurity = async ({ network, tokenAddress }) => {
    if (!network || typeof network !== "string") {
        throw getError("Blockchain network is required.", "VALIDATION_ERROR");
    }

    const normalizedNetwork = network.toLowerCase();
    const chainId = getChainId(normalizedNetwork);
    const normalizedAddress = validateAddress(tokenAddress, "token contract address");

    const authenticity = getTokenAuthenticity(normalizedNetwork, normalizedAddress);

    const url = new URL(`${GOPLUS_BASE_URL}/token_security/${chainId}`);
    url.searchParams.set("contract_addresses", normalizedAddress);

    const data = await goPlusRequest(url);

    if (data.code === 2021 || !data.result?.[normalizedAddress]) {
        return {
            success: true,
            network: normalizedNetwork,
            chainId,
            tokenAddress: normalizedAddress,
            authenticity,
            status: "NO_DATA",
            message: "GoPlus has no security record for this token.",
            riskFlags: [],
            securityData: null
        };
    }

    if (data.code !== 1 && data.code !== 2) {
        throw new Error(`GoPlus token check failed: ${data.message || data.code}`);
    }

    const result = data.result[normalizedAddress];
    const riskFlags = [];

    const riskFields = [
        "is_honeypot",
        "is_mintable",
        "is_blacklisted",
        "is_proxy",
        "can_take_back_ownership",
        "owner_change_balance",
        "hidden_owner",
        "selfdestruct",
        "external_call",
        "is_anti_whale",
        "trading_cooldown",
        "transfer_pausable",
        "cannot_buy",
        "cannot_sell_all"
    ];

    for (const field of riskFields) {
        if (result[field] === "1" || result[field] === 1 || result[field] === true) {
            riskFlags.push(field);
        }
    }

    if (result.is_open_source === "0") {
        riskFlags.push("is_open_source");
    }

    return {
        success: true,
        network: normalizedNetwork,
        chainId,
        tokenAddress: normalizedAddress,
        authenticity,
        status: data.code === 2
            ? "PARTIAL_DATA"
            : riskFlags.length
                ? "RISK_DETECTED"
                : "NO_RISK_FLAGS_RETURNED",
        token: {
            name: result.token_name ?? null,
            symbol: result.token_symbol ?? null,
            decimals: result.decimals ?? null
        },
        riskFlags,
        securityData: result
    };
};

// MALICIOUS ADDRESS CHECK — chain-aware.
export const checkAddressSecurity = async ({ network, address }) => {
    const normalizedNetwork = network?.toLowerCase();
    const chainId = getChainId(normalizedNetwork);
    const normalizedAddress = validateAddress(address);

    const url = new URL(
        `${GOPLUS_BASE_URL}/address_security/${normalizedAddress}`
    );

    url.searchParams.set("chain_id", chainId);

    const data = await goPlusRequest(url);

    if (data.code !== 1 || !data.result) {
        return {
            success: false,
            network: normalizedNetwork,
            chainId,
            address: normalizedAddress,
            status: "NO_DATA",
            riskDetected: null,
            securityData: null
        };
    }

    const result = data.result;
    const riskFields = [
        "cybercrime",
        "money_laundering",
        "phishing_activities",
        "blackmail_activities",
        "stealing_attack",
        "fake_kyc",
        "mixer",
        "sanctioned",
        "honeypot_related_address"
    ];

    const riskFlags = riskFields.filter((field) =>
        result[field] === "1" ||
        result[field] === 1 ||
        result[field] === true
    );

    return {
        success: true,
        network: normalizedNetwork,
        chainId,
        address: normalizedAddress,
        status: riskFlags.length ? "RISK_DETECTED" : "NO_RISK_FLAGS_RETURNED",
        riskDetected: riskFlags.length > 0,
        riskFlags,
        securityData: result
    };
};

// GOPLUS EVM TRANSACTION SIMULATION.
export const simulateTransactionWithGoPlus = async ({
    network,
    transaction
}) => {
    const chainId = getChainId(network?.toLowerCase());

    if (!transaction?.from || !transaction?.to) {
        return {
            status: "INSUFFICIENT_INPUT",
            message: "Sender and recipient are required for GoPlus simulation."
        };
    }

    const body = {
        chain_id: chainId,
        from: validateAddress(transaction.from, "sender address"),
        to: validateAddress(transaction.to, "recipient address"),
        data: transaction.data || "0x",
        value: String(transaction.value ?? "0")
    };

    if (transaction.gas) body.gas_limit = String(transaction.gas);
    if (transaction.gasPrice) body.gas_price = String(transaction.gasPrice);
    if (transaction.maxFeePerGas) body.max_fee_per_gas = String(transaction.maxFeePerGas);
    if (transaction.maxPriorityFeePerGas) {
        body.max_priority_fee_per_gas = String(transaction.maxPriorityFeePerGas);
    }
    if (transaction.nonce !== undefined) body.nonce = String(transaction.nonce);
    if (transaction.accessList) body.access_list = transaction.accessList;

    const data = await goPlusRequest(
        `${GOPLUS_BASE_URL}/transaction_simulation`,
        {
            method: "POST",
            body: JSON.stringify(body)
        }
    );

    if (data.code !== 1) {
        return {
            status: "UNAVAILABLE",
            message: data.message || "GoPlus could not simulate this transaction."
        };
    }

    return {
        status: "COMPLETED",
        provider: "GoPlus",
        result: data.result ?? data
    };
};
