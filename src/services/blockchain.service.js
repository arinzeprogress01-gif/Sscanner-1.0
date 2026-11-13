
import {
    decodeEventLog,
    formatUnits,
    parseAbiItem
} from "viem";

import { getNetworkClient } from "../config/blockchain.config.js";

const TRANSFER_EVENT = parseAbiItem(
    "event Transfer(address indexed from, address indexed to, uint256 value)"
);

const DECIMALS_ABI = [{
    type: "function",
    name: "decimals",
    stateMutability: "view",
    inputs: [],
    outputs: [{ type: "uint8" }]
}];

const SYMBOL_ABI = [{
    type: "function",
    name: "symbol",
    stateMutability: "view",
    inputs: [],
    outputs: [{ type: "string" }]
}];

const tokenMetadataCache = new Map();

const getTokenMetadata = async (client, tokenAddress) => {
    const key = tokenAddress.toLowerCase();

    if (!tokenMetadataCache.has(key)) {
        const metadataPromise = (async () => {
            let decimals = null;
            let symbol = null;

            try {
                decimals = await client.readContract({
                    address: tokenAddress,
                    abi: DECIMALS_ABI,
                    functionName: "decimals"
                });
            } catch {
                // Preserve raw amount when decimals are unavailable.
            }

            try {
                symbol = await client.readContract({
                    address: tokenAddress,
                    abi: SYMBOL_ABI,
                    functionName: "symbol"
                });
            } catch {
                // Some tokens do not expose symbol as a string.
            }

            return { decimals, symbol };
        })();

        tokenMetadataCache.set(key, metadataPromise);
    }

    return tokenMetadataCache.get(key);
};

export const getBlockchainTransaction = async (
    network,
    transactionHash
) => {
    const { client, chainId } = getNetworkClient(network);

    try {
        const actualChainId = await client.getChainId();

        if (actualChainId !== chainId) {
            const error = new Error(
                "RPC endpoint returned an unexpected blockchain network."
            );
            error.code = "RPC_CHAIN_MISMATCH";
            throw error;
        }

        const transaction = await client.getTransaction({
            hash: transactionHash
        });

        let receipt = null;

        try {
            receipt = await client.getTransactionReceipt({
                hash: transactionHash
            });
        } catch (error) {
            if (
                !error.name?.includes("TransactionReceiptNotFound")
            ) {
                throw error;
            }
        }

        const latestBlock = await client.getBlockNumber();

        const isMined =
            transaction.blockNumber !== null &&
            transaction.blockNumber !== undefined;

        let timestamp = null;
        let confirmations = 0;

        if (isMined) {
            confirmations = Number(
                latestBlock - transaction.blockNumber + 1n
            );

            const block = await client.getBlock({
                blockNumber: transaction.blockNumber
            });

            timestamp = new Date(
                Number(block.timestamp) * 1000
            ).toISOString();
        }

        const tokenTransfers = [];

        if (receipt) {
            for (const log of receipt.logs) {
                try {
                    const decoded = decodeEventLog({
                        abi: [TRANSFER_EVENT],
                        data: log.data,
                        topics: log.topics
                    });

                    const metadata = await getTokenMetadata(
                        client,
                        log.address
                    );

                    const rawAmount = decoded.args.value;

                    tokenTransfers.push({
                        tokenAddress: log.address,
                        tokenSymbol: metadata.symbol,
                        decimals: metadata.decimals,
                        from: decoded.args.from,
                        to: decoded.args.to,
                        rawAmount: rawAmount.toString(),
                        amount: metadata.decimals !== null
                            ? formatUnits(rawAmount, metadata.decimals)
                            : null
                    });
                } catch {
                    // Ignore logs that are not decodable standard Transfer events.
                }
            }
        }

        const transactionStatus = receipt
            ? receipt.status === "success"
                ? "SUCCESSFUL"
                : "FAILED"
            : isMined
                ? "CONFIRMING"
                : "PENDING";

        return {
            exists: true,
            network,
            chainId,
            transactionHash: transaction.hash,
            transactionStatus,

            sender: transaction.from,
            recipient: transaction.to,

            nativeTransfer: {
                asset: "Native currency",
                recipient: transaction.to,
                rawAmount: transaction.value.toString(),
                amount: formatUnits(transaction.value, 18),
                scope: "TOP_LEVEL_TRANSACTION_ONLY"
            },

            tokenTransfers,

            blockNumber: transaction.blockNumber?.toString() ?? null,
            confirmations,
            timestamp,

            transactionIndex:
                receipt?.transactionIndex?.toString() ?? null,

            requiredConfirmations:
                getNetworkClient(network).requiredConfirmations
        };
    } catch (error) {
        if (
            error.code === "RPC_CHAIN_MISMATCH" ||
            error.code === "UNSUPPORTED_NETWORK" ||
            error.code === "RPC_NOT_CONFIGURED"
        ) {
            throw error;
        }

        if (error.name?.includes("TransactionNotFound")) {
            const notFound = new Error(
                "Transaction was not found on the selected network."
            );
            notFound.code = "TRANSACTION_NOT_FOUND";
            throw notFound;
        }

        throw error;
    }
};