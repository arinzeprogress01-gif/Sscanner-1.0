
import { createHash } from "node:crypto";
import { getError } from "../utils/transaction.utils.js";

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

const getAccessToken = async () => {
    const appKey = process.env.GOPLUS_API_KEY;
    const appSecret = process.env.GOPLUS_API_SECRET;

    if (!appKey || !appSecret) {
        throw new Error("GoPlus API credentials are missing.");
    }

    if (
        cachedAccessToken &&
        Date.now() < tokenExpiresAt
    ) {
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
        body: JSON.stringify({
            app_key: appKey,
            time,
            sign
        }),
        signal: AbortSignal.timeout(15000)
    });

    const data = await response.json();

    if (!response.ok || data.code !== 1) {
        throw new Error(
            `GoPlus authentication failed: ${data.message || response.status}`
        );
    }

    const accessToken = data.result?.access_token;
    const expiresIn = Number(data.result?.expires_in);

    if (!accessToken) {
        throw new Error("GoPlus did not return an access token.");
    }

    cachedAccessToken = accessToken;

    tokenExpiresAt = Date.now() +
        (Number.isFinite(expiresIn) && expiresIn > 60
            ? expiresIn - 60
            : 300) * 1000;

    return cachedAccessToken;
};

export const checkTokenSecurity = async ({
    network,
    tokenAddress
}) => {
    if (!network || typeof network !== "string") {
        throw getError("Blockchain network is required.", "VALIDATION_ERROR");
    }

    if (!tokenAddress || !ADDRESS_REGEX.test(tokenAddress)) {
        throw getError("A valid token contract address is required.", "VALIDATION_ERROR");
    }

    const normalizedNetwork = network.toLowerCase();
    const chainId = NETWORK_CHAIN_IDS[normalizedNetwork];

    if (!chainId) {
        throw getError(`Unsupported network: ${network}`, "UNSUPPORTED_NETWORK");
    }

    const normalizedAddress = tokenAddress.toLowerCase();

    const accessToken = await getAccessToken();

    const url = new URL(
        `${GOPLUS_BASE_URL}/token_security/${chainId}`
    );

    url.searchParams.set(
        "contract_addresses",
        normalizedAddress
    );

    const response = await fetch(url, {
        method: "GET",
        headers: {
            accept: "application/json",
            Authorization: accessToken
        },
        signal: AbortSignal.timeout(15000)
    });

    const data = await response.json();

    if (!response.ok) {
        if (response.status === 401) {
            cachedAccessToken = null;
            tokenExpiresAt = 0;
        }

        throw new Error(
            `GoPlus security API failed: ${data.message || response.status}`
        );
    }

    if (data.code === 2021) {
        return {
            success: true,
            network: normalizedNetwork,
            chainId,
            tokenAddress,
            status: "NO_DATA",
            message: "GoPlus has no security information for this contract.",
            securityData: null
        };
    }

    if (data.code !== 1 && data.code !== 2) {
        throw new Error(
            `GoPlus security check failed: ${data.message || data.code}`
        );
    }

    const result = data.result?.[normalizedAddress] ?? null;

    if (!result) {
        return {
            success: true,
            network: normalizedNetwork,
            chainId,
            tokenAddress,
            status: "NO_DATA",
            message: "GoPlus returned no security record.",
            securityData: null
        };
    }

    const riskFlags = [];

    const riskFields = [
        "is_honeypot",
        "is_mintable",
        "is_blacklisted",
        "is_open_source",
        "is_proxy",
        "can_take_back_ownership",
        "owner_change_balance",
        "hidden_owner",
        "selfdestruct",
        "external_call",
        "is_anti_whale",
        "trading_cooldown",
        "transfer_pausable"
    ];

    for (const field of riskFields) {
        const value = result[field];

        if (field === "is_open_source" && value === "0") {
            riskFlags.push(field);
        } else if (
            field !== "is_open_source" &&
            value === "1"
        ) {
            riskFlags.push(field);
        }
    }

    return {
        success: true,
        network: normalizedNetwork,
        chainId,
        tokenAddress,
        status: data.code === 2
            ? "PARTIAL_DATA"
            : riskFlags.length > 0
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
