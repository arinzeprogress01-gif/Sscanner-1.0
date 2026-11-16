import { createHash } from "node:crypto";
import { isAddress } from "viem";
import { getError } from "../utils/transaction.utils.js";

const GOPLUS_BASE_URL = "https://api.gopluslabs.io/api/v1";

const NETWORK_CHAIN_IDS = {
    ethereum: "1",
    base: "8453",
    arbitrum: "42161",
    polygon: "137",
    op_mainnet: "10"
};

let cachedAccessToken = null;
let tokenExpiresAt = 0;

const getAccessToken = async () => {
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

    cachedAccessToken = data.result?.access_token;

    if (!cachedAccessToken) {
        throw new Error("GoPlus did not return an access token.");
    }

    const expiresIn = Number(data.result?.expires_in);

    tokenExpiresAt = Date.now() +
        (Number.isFinite(expiresIn) && expiresIn > 60
            ? expiresIn - 60
            : 300) * 1000;

    return cachedAccessToken;
};

export const checkWalletSecurity = async ({
    network,
    walletAddress
}) => {
    if (!network || typeof network !== "string") {
        throw getError(
            "Blockchain network is required.",
            "VALIDATION_ERROR"
        );
    }

    if (
        !walletAddress ||
        typeof walletAddress !== "string" ||
        !isAddress(walletAddress)
    ) {
        throw getError(
            "A valid EVM wallet address is required.",
            "VALIDATION_ERROR"
        );
    }

    const normalizedNetwork = network.toLowerCase().trim();
    const chainId = NETWORK_CHAIN_IDS[normalizedNetwork];

    if (!chainId) {
        throw getError(
            "Wallet security checks are not currently supported on this network.",
            "UNSUPPORTED_NETWORK"
        );
    }

    const normalizedAddress = walletAddress.toLowerCase();
    const accessToken = await getAccessToken();

    const url = new URL(
        `${GOPLUS_BASE_URL}/address_security/${normalizedAddress}`
    );

    url.searchParams.set("chain_id", chainId);

    const response = await fetch(url, {
        method: "GET",
        headers: {
            accept: "application/json",
            Authorization: `Bearer ${accessToken}`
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
            `GoPlus address security API failed: ${data.message || response.status}`
        );
    }

    if (data.code !== 1) {
        throw new Error(
            `GoPlus address security check failed: ${data.message || data.code}`
        );
    }

    const result = data.result ?? {};

    if (Object.keys(result).length === 0) {
        return {
            network: normalizedNetwork,
            chainId,
            walletAddress,
            status: "NO_DATA",
            riskLevel: "UNKNOWN",
            message: "No wallet security information was returned by GoPlus.",
            riskFlags: [],
            securityData: null
        };
    }

    const addressInfo = result.address_info ?? {};

    const maliciousBehavior = Array.isArray(result.malicious_behavior)
        ? result.malicious_behavior
        : [];

    const riskFlags = maliciousBehavior.map((item) => ({
        code: item,
        label: String(item).replace(/_/g, " ")
    }));

    if (
        result.malicious_address === "1" &&
        riskFlags.length === 0
    ) {
        riskFlags.push({
            code: "MALICIOUS_ADDRESS",
            label: "Address identified as malicious"
        });
    }

    if (
        addressInfo.doubt_list === "1" &&
        !riskFlags.some((flag) => flag.code === "BLACKLIST_DOUBT")
    ) {
        riskFlags.push({
            code: "BLACKLIST_DOUBT",
            label: "Address is on a suspicious-address list"
        });
    }

    const isFlagged =
        result.malicious_address === "1" ||
        addressInfo.doubt_list === "1" ||
        riskFlags.length > 0;

    return {
        network: normalizedNetwork,
        chainId,
        walletAddress,
        status: isFlagged ? "RISK_DETECTED" : "NO_RISK_FLAGS_RETURNED",
        riskLevel: isFlagged ? "HIGH" : "NO_KNOWN_RISK",
        message: isFlagged
            ? "GoPlus identified potential security risks associated with this address."
            : "GoPlus returned no known malicious-address indicators.",
        riskFlags,
        addressInfo: {
            contractName: addressInfo.contract_name ?? null,
            tag: addressInfo.tag ?? null,
            isContract: addressInfo.is_contract ?? null,
            isTrusted: addressInfo.trust_list === "1",
            isSuspicious: addressInfo.doubt_list === "1"
        },
        securityData: result
    };
};