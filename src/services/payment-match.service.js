import {
    parseUnits,
    isAddress
} from "viem";

import { verifyTransaction } from "./transaction-verification.service.js";

import {
    normalizeAddress,
    isValidAmount,
    getError
} from "../utils/transaction.utils.js";

export const matchPayment = async ({
    network,
    transactionHash,
    expectedAmount,
    expectedRecipient,
    expectedAsset
}) => {
    if (!isValidAmount(expectedAmount)) {
        throw getError("Enter a valid expected payment amount.", "VALIDATION_ERROR");
    }

    if (!isAddress(expectedRecipient)) {
        throw getError("A valid recipient wallet address is required.", "VALIDATION_ERROR");
    }

    if (
        typeof expectedAsset !== "string" ||
        !expectedAsset.trim()
    ) {
        throw getError(
            "Expected asset is required. Use native or a token contract address.",
            "VALIDATION_ERROR"
        );
    }

    const report = await verifyTransaction({
        network,
        transactionHash
    });

    if (report.transactionStatus === "PENDING") {
        return {
            result: "PENDING",
            message: "Transaction is awaiting confirmation.",
            report
        };
    }

    if (report.transactionStatus === "FAILED") {
        return {
            result: "MISMATCHED",
            message: "The transaction failed on the blockchain.",
            report
        };
    }

    const nativeAsset = expectedAsset.toLowerCase() === "native";

    const actualTransfer = nativeAsset
        ? {
            to: report.recipient,
            amount: report.nativeTransfer.amount,
            decimals: 18
        }
        : report.tokenTransfers.find((transfer) =>
            normalizeAddress(transfer.tokenAddress) ===
            normalizeAddress(expectedAsset) &&
            normalizeAddress(transfer.to) ===
            normalizeAddress(expectedRecipient)
        );

    if (!actualTransfer) {
        return {
            result: "MISMATCHED",
            message: "The expected asset transfer was not found.",
            report
        };
    }

    if (
        normalizeAddress(actualTransfer.to) !==
        normalizeAddress(expectedRecipient)
    ) {
        return {
            result: "MISMATCHED",
            message: "Recipient address does not match.",
            report
        };
    }

    const decimals = actualTransfer.decimals;

    if (decimals === null || decimals === undefined) {
        return {
            result: "MISMATCHED",
            message: "Token precision could not be verified.",
            report
        };
    }

    const expectedRaw = parseUnits(expectedAmount, decimals);
    const actualRaw = parseUnits(actualTransfer.amount, decimals);

    const matched = expectedRaw === actualRaw;

    return {
        result: matched ? "MATCHED" : "MISMATCHED",
        message: matched
            ? "Payment details match the blockchain record."
            : "The transferred amount does not match the expected amount.",
        comparison: {
            expectedAmount,
            actualAmount: actualTransfer.amount,
            expectedRecipient,
            actualRecipient: actualTransfer.to,
            expectedAsset,
            matched
        },
        report
    };
};