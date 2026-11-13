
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
    nativeCurrency: {
        name: "Ether",
        symbol: "ETH",
        decimals: 18
    },
    rpcUrls: {
        default: { http: [] }
    }
});

const worldChain = defineChain({
    id: 480,
    name: "World Chain",
    nativeCurrency: {
        name: "Ether",
        symbol: "ETH",
        decimals: 18
    },
    rpcUrls: {
        default: { http: [] }
    }
});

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

        return [
            name,
            {
                chain: config.chain,
                chainId: config.chain.id,
                requiredConfirmations: Number(
                    process.env[`CONFIRMATIONS_${name.toUpperCase()}`]
                ) || config.confirmations,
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