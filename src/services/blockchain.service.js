import {
    decodeEventLog,
    formatUnits,
    parseAbiItem
} from "viem";

import { getNetworkClient } from "../config/blockchain.config.js";

const TRANSFER_EVENT = parseAbiItem(
    "event Transfer(address indexed from, address indexed to, uint256 value)"
);

export const getBlockchainTransaction = async (
    network,
    transactionHash
) => {
    const { client, chainId } = getNetworkClient(network);

    try {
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

        let timestamp = null;
        let confirmations = 0;

        if (transaction.blockNumber !== null) {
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

                    let decimals = null;
                    let symbol = null;

                    try {
                        decimals = await client.readContract({
                            address: log.address,
                            abi: [{
                                type: "function",
                                name: "decimals",
                                stateMutability: "view",
                                inputs: [],
                                outputs: [{ type: "uint8" }]
                            }],
                            functionName: "decimals"
                        });

                        symbol = await client.readContract({
                            address: log.address,
                            abi: [{
                                type: "function",
                                name: "symbol",
                                stateMutability: "view",
                                inputs: [],
                                outputs: [{ type: "string" }]
                            }],
                            functionName: "symbol"
                        });
                    } catch {
                        // Keep raw token data if metadata is unavailable.
                    }

                    const rawAmount = decoded.args.value;

                    tokenTransfers.push({
                        tokenAddress: log.address,
                        tokenSymbol: symbol,
                        decimals,
                        from: decoded.args.from,
                        to: decoded.args.to,
                        rawAmount: rawAmount.toString(),
                        amount: decimals !== null
                            ? formatUnits(rawAmount, decimals)
                            : null
                    });
                } catch {
                    // Ignore logs that are not standard Transfer events.
                }
            }
        }

        return {
            exists: true,
            network,
            chainId,
            transactionHash: transaction.hash,
            transactionStatus: !receipt
                ? "PENDING"
                : receipt.status === "success"
                    ? "SUCCESSFUL"
                    : "FAILED",

            sender: transaction.from,
            recipient: transaction.to,

            nativeTransfer: {
                asset: "Native currency",
                rawAmount: transaction.value.toString(),
                amount: formatUnits(transaction.value, 18)
            },

            tokenTransfers,

            blockNumber: transaction.blockNumber?.toString() || null,
            confirmations,
            timestamp,

            transactionIndex: receipt?.transactionIndex?.toString() ?? null
        };
    } catch (error) {
        if (
            error.name?.includes("TransactionNotFound") ||
            error.name?.includes("TransactionReceiptNotFound")
        ) {
            const notFound = new Error(
                "Transaction was not found on the selected network."
            );
            notFound.code = "TRANSACTION_NOT_FOUND";
            throw notFound;
        }

        throw error;
    }
};