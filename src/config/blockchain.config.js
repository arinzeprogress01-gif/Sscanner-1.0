import "dotenv/config";

import {
    createPublicClient,
    defineChain,
    fallback,
    http
} from "viem";

import {
    mainnet,
    base,
    arbitrum,
    polygon,
    optimism
} from "viem/chains";

const robinhood = defineChain({
    id: 4663,
    name: "Robinhood Chain",
    nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
    rpcUrls: { default: { http: [] } },
    blockExplorers: {
        default: {
            name: "Robinhood Chain Explorer",
            url: "https://robinhoodchain.blockscout.com"
        }
    }
});

const worldChain = defineChain({
    id: 480,
    name: "World Chain",
    nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
    rpcUrls: { default: { http: [] } }
});

// Token authenticity registries.
// Addresses must be verified against authoritative issuer information.


const createNetworkRegistry = () => ({
    ethereum: {},
    base: {},
    arbitrum: {},
    polygon: {},
    op_mainnet: {},
    robinhood: {},
    world_chain: {}
});

export const trustedTokenRegistry = createNetworkRegistry();
export const recognizedTokenRegistry = createNetworkRegistry();
export const knownFraudulentTokenRegistry = createNetworkRegistry();

const registerToken = (registry, network, address, details) => {
    registry[network][address.toLowerCase()] = details;
};

// Circle-issued native USDC deployments.
const circleUSDC = {
    symbol: "USDC",
    name: "USD Coin",
    decimals: 6,
    issuer: "Circle",
    verificationLevel: "ISSUER_VERIFIED",
    verificationSource: "Official Circle deployment information"
};

registerToken(trustedTokenRegistry, "ethereum",
    "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", circleUSDC);

registerToken(trustedTokenRegistry, "base",
    "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", circleUSDC);

registerToken(trustedTokenRegistry, "arbitrum",
    "0xaf88d065e77c8cC2239327C5EDb3A432268e5831", circleUSDC);

registerToken(trustedTokenRegistry, "polygon",
    "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359", circleUSDC);

registerToken(trustedTokenRegistry, "op_mainnet",
    "0x0b2c639c533813f4aa9d7837caf62653d097ff85", circleUSDC);

registerToken(trustedTokenRegistry, "world_chain",
    "0x79A02482A880bCe3F13E09da970dC34dB4cD24D1", circleUSDC);

// Official Ethereum USDT deployment.
registerToken(trustedTokenRegistry, "ethereum",
    "0xdac17f958d2ee523a2206206994597c13d831ec7", {
    symbol: "USDT",
    name: "Tether USD",
    decimals: 6,
    issuer: "Tether",
    verificationLevel: "ISSUER_VERIFIED",
    verificationSource: "Official Tether contract information"
});

// GoPlus lists this as a supported mainstream Robinhood asset.
// It is recognised, but deliberately not labelled issuer-verified.
registerToken(recognizedTokenRegistry, "robinhood",
    "0x5fc5360D0400a0Fd4f2af552ADD042D716F1d168", {
    symbol: "USDG",
    name: "Global Dollar",
    verificationLevel: "ECOSYSTEM_RECOGNIZED",
    verificationSource: "GoPlus supported mainstream token list"
});

const getRegistryEntry = (registry, network, tokenAddress) => {
    if (typeof network !== "string" || typeof tokenAddress !== "string") {
        return null;
    }

    return registry[network.toLowerCase()]?.[tokenAddress.toLowerCase()] ?? null;
};

export const getTrustedToken = (network, tokenAddress) =>
    getRegistryEntry(trustedTokenRegistry, network, tokenAddress);

export const getRecognizedToken = (network, tokenAddress) =>
    getRegistryEntry(recognizedTokenRegistry, network, tokenAddress);

export const getKnownFraudulentToken = (network, tokenAddress) =>
    getRegistryEntry(knownFraudulentTokenRegistry, network, tokenAddress);

export const getTokenAuthenticity = (network, tokenAddress) => {
    const fraudulent = getKnownFraudulentToken(network, tokenAddress);
    if (fraudulent) {
        return { status: "FRAUDULENT", details: fraudulent };
    }

    const trusted = getTrustedToken(network, tokenAddress);
    if (trusted) {
        return { status: "TRUSTED", details: trusted };
    }

    const recognized = getRecognizedToken(network, tokenAddress);
    if (recognized) {
        return { status: "RECOGNIZED", details: recognized };
    }

    return {
        status: "UNVERIFIED",
        details: null
    };
};


// Trace API support varies by network.
const defaultTraceNetworks = ["ethereum", "polygon"];

const traceEnabledNetworks = new Set(
    (process.env.TRACE_ENABLED_NETWORKS ||
        defaultTraceNetworks.join(","))
        .split(",")
        .map((name) => name.trim().toLowerCase())
        .filter(Boolean)
);

const networkDefinitions = {
    ethereum: {
        chain: mainnet,
        rpcUrl: process.env.ETHEREUM_RPC_URL,
        fallbackUrl: process.env.ETHEREUM_FALLBACK_RPC_URL,
        confirmations: 12
    },
    base: {
        chain: base,
        rpcUrl: process.env.BASE_RPC_URL,
        fallbackUrl: process.env.BASE_FALLBACK_RPC_URL,
        confirmations: 20
    },
    arbitrum: {
        chain: arbitrum,
        rpcUrl: process.env.ARBITRUM_RPC_URL,
        fallbackUrl: process.env.ARBITRUM_FALLBACK_RPC_URL,
        confirmations: 20
    },
    polygon: {
        chain: polygon,
        rpcUrl: process.env.POLYGON_RPC_URL,
        fallbackUrl: process.env.POLYGON_FALLBACK_RPC_URL,
        confirmations: 128
    },
    op_mainnet: {
        chain: optimism,
        rpcUrl: process.env.OP_MAINNET_RPC_URL,
        fallbackUrl: process.env.OP_MAINNET_FALLBACK_RPC_URL,
        confirmations: 20
    },
    robinhood: {
        chain: robinhood,
        rpcUrl: process.env.ROBINHOOD_RPC_URL,
        fallbackUrl: process.env.ROBINHOOD_FALLBACK_RPC_URL,
        confirmations: 20
    },
    world_chain: {
        chain: worldChain,
        rpcUrl: process.env.WORLD_CHAIN_RPC_URL,
        fallbackUrl: process.env.WORLD_CHAIN_FALLBACK_RPC_URL,
        confirmations: 20
    }
};

const HTTP_OPTIONS = {
    timeout: 12000,
    retryCount: 1
};

const createTransport = (primaryUrl, fallbackUrl) => {
    const urls = [primaryUrl, fallbackUrl].filter(Boolean);

    if (urls.length === 0) return null;

    const transports = urls.map((url) => http(url, HTTP_OPTIONS));

    return transports.length === 1
        ? transports[0]
        : fallback(transports);
};

export const supportedNetworks = Object.fromEntries(
    Object.entries(networkDefinitions).map(([name, config]) => {
        const transport = createTransport(
            config.rpcUrl,
            config.fallbackUrl
        );

        const configuredConfirmations = Number(
            process.env[`CONFIRMATIONS_${name.toUpperCase()}`]
        );

        return [
            name,
            {
                chain: config.chain,
                chainId: config.chain.id,
                requiredConfirmations:
                    Number.isInteger(configuredConfirmations) &&
                        configuredConfirmations > 0
                        ? configuredConfirmations
                        : config.confirmations,
                traceSupported: traceEnabledNetworks.has(name),
                traceMethod: name === "arbitrum"
                    ? "arbtrace_transaction"
                    : "trace_transaction",
                client: transport
                    ? createPublicClient({
                        chain: config.chain,
                        transport
                    })
                    : null
            }
        ];
    })
);

export const getNetworkClient = (network) => {
    const selected = supportedNetworks[network];

    if (!selected) {
        const error = new Error("Unsupported blockchain network.");
        error.code = "UNSUPPORTED_NETWORK";
        throw error;
    }

    if (!selected.client) {
        const error = new Error(
            `RPC URL is not configured for ${network}.`
        );
        error.code = "RPC_NOT_CONFIGURED";
        throw error;
    }

    return selected;
};