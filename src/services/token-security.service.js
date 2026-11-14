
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

export const checkTokenSecurity = async ({ network, tokenAddress }) => {
    if (!network || typeof network !== "string") {
        throw new Error("Blockchain network is required.");
    }

    if (!tokenAddress || !ADDRESS_REGEX.test(tokenAddress)) {
        throw new Error("A valid token contract address is required.");
    }

    const chainId = NETWORK_CHAIN_IDS[network.toLowerCase()];

    if (!chainId) {
        throw new Error(`Unsupported network: ${network}`);
    }

    const url = new URL(
        `${GOPLUS_BASE_URL}/token_security/${chainId}`
    );

    url.searchParams.set(
        "contract_addresses",
        tokenAddress.toLowerCase()
    );

    const response = await fetch(url, {
        method: "GET",
        headers: {
            accept: "application/json"
        },
        signal: AbortSignal.timeout(15000)
    });

    if (!response.ok) {
        throw new Error(`GoPlus API returned HTTP ${response.status}`);
    }

    const data = await response.json();

    if (data.code !== 1) {
        throw new Error(data.message || "GoPlus security check failed.");
    }

    const result =
        data.result?.[tokenAddress.toLowerCase()] ?? null;

    if (!result) {
        return {
            success: true,
            network: network.toLowerCase(),
            chainId,
            tokenAddress,
            status: "NO_DATA",
            message: "GoPlus returned no security record for this token.",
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
        network: network.toLowerCase(),
        chainId,
        tokenAddress,
        status: riskFlags.length > 0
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
