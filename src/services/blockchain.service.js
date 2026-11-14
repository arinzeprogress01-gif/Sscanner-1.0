import {
    decodeEventLog,
    formatUnits,
    parseAbiItem
} from "viem";

import {
    getNetworkClient,
    getTrustedToken
} from "../config/blockchain.config.js";

import {
    getKnownFraudulentToken
} from "../config/blockchain.config.js";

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

const getTokenMetadata = async (
    client,
    network,
    chainId,
    tokenAddress
) => {
    const key = `${chainId}:${tokenAddress.toLowerCase()}`;

    if (!tokenMetadataCache.has(key)) {
        const metadataPromise = (async () => {
            let decimals = null;
            let symbol = null;

            try {
                const value = await client.readContract({
                    address: tokenAddress,
                    abi: DECIMALS_ABI,
                    functionName: "decimals"
                });

                if (
                    Number.isInteger(Number(value)) &&
                    Number(value) >= 0 &&
                    Number(value) <= 255
                ) {
                    decimals = Number(value);
                }
            } catch {
                // Token precision unavailable.
            }

            try {
                symbol = await client.readContract({
                    address: tokenAddress,
                    abi: SYMBOL_ABI,
                    functionName: "symbol"
                });
            } catch {
                // Token symbol unavailable.
            }

            const trustedDefinition = getTrustedToken(
                network,
                tokenAddress
            );

            const fraudulentDefinition = getKnownFraudulentToken(
                network,
                tokenAddress
            );

            let authenticity = "UNVERIFIED";
            let authenticityReason = "NO_TRUSTED_RECORD";

            if (fraudulentDefinition) {
                authenticity = "FAKE";
                authenticityReason = "KNOWN_FRAUDULENT_CONTRACT";
            } else if (trustedDefinition) {
                if (
                    decimals === null ||
                    !symbol
                ) {
                    authenticity = "UNVERIFIABLE";
                    authenticityReason = "TOKEN_METADATA_UNAVAILABLE";
                } else if (
                    String(symbol).toUpperCase() !==
                    trustedDefinition.symbol.toUpperCase() ||
                    decimals !== trustedDefinition.decimals
                ) {
                    authenticity = "UNVERIFIABLE";
                    authenticityReason = "TRUSTED_METADATA_MISMATCH";
                } else {
                    authenticity = "VERIFIED";
                    authenticityReason = "TRUSTED_CONTRACT_MATCH";
                }
            } else if (decimals === null || !symbol) {
                authenticity = "UNVERIFIABLE";
                authenticityReason = "TOKEN_METADATA_UNAVAILABLE";
            }

            return {
                decimals,
                symbol,

                authenticity,
                authenticityReason,

                // Retain compatibility with existing payment matching.
                isTrusted: authenticity === "VERIFIED",
                trustStatus: authenticity,

                trustedAsset: trustedDefinition
                    ? {
                        symbol: trustedDefinition.symbol,
                        issuer: trustedDefinition.issuer
                    }
                    : null,

                fraudulentAsset: fraudulentDefinition
                    ? {
                        symbol: fraudulentDefinition.symbol || null,
                        reason: fraudulentDefinition.reason || null
                    }
                    : null
            };
        })();

        tokenMetadataCache.set(key, metadataPromise);
    }

    return tokenMetadataCache.get(key);
};

const isMissingReceiptError = (error) =>
    error?.name?.includes("TransactionReceiptNotFound") ||
    error?.name?.includes("ReceiptNotFound");

const isMissingTransactionError = (error) =>
    error?.name?.includes("TransactionNotFound");

const getInternalNativeTransfers = async (
    client,
    transactionHash,
    traceMethod
) => {
    const rawTraces = await client.request({
        method: traceMethod,
        params: [transactionHash]
    });

    const traces = Array.isArray(rawTraces)
        ? rawTraces
        : Array.isArray(rawTraces?.result)
            ? rawTraces.result
            : [];

    return traces.flatMap((item) => {
        const trace = item?.value ?? item;
        const action = trace?.action;

        if (
            !action ||
            !Array.isArray(trace.traceAddress) ||
            trace.traceAddress.length === 0 ||
            trace.error
        ) {
            return [];
        }

        const traceType = String(trace.type || "").toLowerCase();

        const isCall = traceType === "call" &&
            (!action.callType || action.callType === "call");

        const isCreate = traceType === "create";

        const isSelfDestruct =
            traceType === "suicide" ||
            traceType === "selfdestruct";

        if (!isCall && !isCreate && !isSelfDestruct) return [];

        const recipient = isSelfDestruct
            ? action.refundAddress
            : isCreate
                ? trace.result?.address
                : action.to;

        const value = isSelfDestruct
            ? action.balance
            : action.value;

        if (!recipient || !value) return [];

        let rawAmount;

        try {
            rawAmount = BigInt(value);
        } catch {
            return [];
        }

        if (rawAmount <= 0n) return [];

        return [{
            type: "INTERNAL",
            traceType: trace.type,
            from: action.from || action.address || null,
            to: recipient,
            rawAmount: rawAmount.toString(),
            amount: formatUnits(rawAmount, 18),
            traceAddress: trace.traceAddress
        }];
    });
};

export const getBlockchainTransaction = async (
    network,
    transactionHash
) => {
    const {
        client,
        chainId,
        requiredConfirmations,
        traceSupported,
        traceMethod
    } = getNetworkClient(network);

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
            if (!isMissingReceiptError(error)) throw error;
        }

        const latestBlock = await client.getBlockNumber();

        const isMined =
            transaction.blockNumber !== null &&
            transaction.blockNumber !== undefined;

        let timestamp = null;
        let confirmations = 0;

        if (isMined) {
            const confirmationCount =
                latestBlock >= transaction.blockNumber
                    ? latestBlock - transaction.blockNumber + 1n
                    : 0n;

            confirmations = Number(confirmationCount);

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
                        network,
                        chainId,
                        log.address
                    );

                    const rawAmount = decoded.args.value;

                    tokenTransfers.push({
                        tokenAddress: log.address,
                        tokenSymbol: metadata.symbol,
                        decimals: metadata.decimals,
                        isTrusted: metadata.isTrusted,
                        trustStatus: metadata.trustStatus,
                        trustedAsset: metadata.trustedAsset,
                        authenticity: metadata.authenticity,
                        authenticityReason: metadata.authenticityReason,
                        from: decoded.args.from,
                        to: decoded.args.to,
                        rawAmount: rawAmount.toString(),
                        amount: metadata.decimals !== null
                            ? formatUnits(rawAmount, metadata.decimals)
                            : null
                    });
                } catch {
                    // Ignore non-standard ERC-20 Transfer logs.
                }
            }
        }

        const executionStatus = !receipt
            ? "PENDING_RECEIPT"
            : receipt.status === "success"
                ? "SUCCESSFUL"
                : "FAILED";

        let transactionStatus;

        if (!isMined) {
            transactionStatus = "PENDING";
        } else if (!receipt) {
            transactionStatus = "CONFIRMING";
        } else if (receipt.status === "reverted") {
            transactionStatus = "FAILED";
        } else {
            transactionStatus =
                confirmations >= requiredConfirmations
                    ? "SUCCESSFUL"
                    : "CONFIRMING";
        }

        const nativeRawAmount = transaction.value;
        const nativeTransfers = [];

        const topLevelRecipient =
            transaction.to || receipt?.contractAddress || null;

        if (nativeRawAmount > 0n && topLevelRecipient) {
            nativeTransfers.push({
                type: "TOP_LEVEL",
                from: transaction.from,
                to: topLevelRecipient,
                rawAmount: nativeRawAmount.toString(),
                amount: formatUnits(nativeRawAmount, 18),
                traceAddress: []
            });
        }

        let traceStatus = traceSupported
            ? "NOT_REQUESTED"
            : "NOT_SUPPORTED";

        if (
            traceSupported &&
            receipt?.status === "success" &&
            isMined
        ) {
            try {
                const internalTransfers =
                    await getInternalNativeTransfers(
                        client,
                        transactionHash,
                        traceMethod
                    );

                nativeTransfers.push(...internalTransfers);
                traceStatus = "AVAILABLE";
            } catch {
                traceStatus = "UNAVAILABLE";
            }
        }

        return {
            exists: true,
            network,
            chainId,
            transactionHash: transaction.hash,

            // Time SafeSign generated this verification report.
            verifiedAt: new Date().toISOString(),

            transactionStatus,
            executionStatus,

            sender: transaction.from,
            recipient: transaction.to,

            nativeTransfer: {
                asset: "Native currency",
                recipient: topLevelRecipient,
                rawAmount: nativeRawAmount.toString(),
                amount: formatUnits(nativeRawAmount, 18),
                scope: "TOP_LEVEL_TRANSACTION_ONLY"
            },

            nativeTransfers,
            traceStatus,
            tokenTransfers,

            blockNumber: transaction.blockNumber?.toString() ?? null,
            confirmations,
            requiredConfirmations,
            timestamp,

            transactionIndex:
                receipt?.transactionIndex?.toString() ?? null
        };
    } catch (error) {
        if (
            error.code === "RPC_CHAIN_MISMATCH" ||
            error.code === "UNSUPPORTED_NETWORK" ||
            error.code === "RPC_NOT_CONFIGURED"
        ) {
            throw error;
        }

        if (isMissingTransactionError(error)) {
            const notFound = new Error(
                "Transaction was not found on the selected network."
            );
            notFound.code = "TRANSACTION_NOT_FOUND";
            throw notFound;
        }

        throw error;
    }
};