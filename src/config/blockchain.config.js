import "dotenv/config";

import { createPublicClient, http } from "viem";

import {
    mainnet,
    polygon,
    arbitrum
} from "viem/chains";

const networkDefinitions = {
    ethereum: {
        chain: mainnet,
        rpcUrl: process.env.ETHEREUM_RPC_URL
    },

    polygon: {
        chain: polygon,
        rpcUrl: process.env.POLYGON_RPC_URL
    },

    arbitrum: {
        chain: arbitrum,
        rpcUrl: process.env.ARBITRUM_RPC_URL
    }
};

export const supportedNetworks = Object.fromEntries(
    Object.entries(networkDefinitions).map(([name, config]) => [
        name,
        {
            chain: config.chain,
            chainId: config.chain.id,
            client: config.rpcUrl
                ? createPublicClient({
                    chain: config.chain,
                    transport: http(config.rpcUrl, {
                        timeout: 12000,
                        retryCount: 1
                    })
                })
                : null
        }
    ])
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