
import {
    parseUnits,
    isAddress,
    formatUnits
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
        throw getError(
            "Enter a valid expected payment amount.",
            "VALIDATION_ERROR"
        );
    }

    if (!isAddress(expectedRecipient)) {
        throw getError(
            "A valid recipient wallet address is required.",
            "VALIDATION_ERROR"
        );
    }

    if (
        typeof expectedAsset !== "string" ||
        (
            expectedAsset.toLowerCase() !== "native" &&
            !isAddress(expectedAsset)
        )
    ) {
        throw getError(
            "Expected asset must be native or a valid token contract address.",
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
            message: "Transaction is awaiting inclusion in a block.",
            report
        };
    }

    if (report.transactionStatus === "CONFIRMING") {
        return {
            result: "CONFIRMING",
            message: "Transaction is mined, but its receipt is not yet available.",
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

    let actualRaw = 0n;
    let decimals = 18;
    let actualRecipient = expectedRecipient;
    let actualAmount = "0";

    if (nativeAsset) {
        actualRecipient = report.nativeTransfer.recipient;

        if (
            !actualRecipient ||
            normalizeAddress(actualRecipient) !==
                normalizeAddress(expectedRecipient)
        ) {
            return {
                result: "MISMATCHED",
                message: "Native transfer recipient does not match.",
                report
            };
        }

        actualRaw = BigInt(report.nativeTransfer.rawAmount);
        actualAmount = formatUnits(actualRaw, decimals);
    } else {
        const matchingTransfers = report.tokenTransfers.filter(
            (transfer) =>
                normalizeAddress(transfer.tokenAddress) ===
                    normalizeAddress(expectedAsset) &&
                normalizeAddress(transfer.to) ===
                    normalizeAddress(expectedRecipient)
        );

        if (matchingTransfers.length === 0) {
            return {
                result: "MISMATCHED",
                message: "The expected token transfer was not found.",
                report
            };
        }

        const tokenDecimals = matchingTransfers[0].decimals;

        if (
            tokenDecimals === null ||
            tokenDecimals === undefined ||
            matchingTransfers.some(
                (transfer) => transfer.decimals !== tokenDecimals
            )
        ) {
            return {
                result: "UNVERIFIABLE",
                message: "Token precision could not be verified.",
                report
            };
        }

        decimals = tokenDecimals;

        actualRaw = matchingTransfers.reduce(
            (total, transfer) =>
                total + BigInt(transfer.rawAmount),
            0n
        );

        actualAmount = formatUnits(actualRaw, decimals);
    }

    let expectedRaw;

    try {
        expectedRaw = parseUnits(expectedAmount, decimals);
    } catch {
        throw getError(
            "Expected amount has more decimal places than the asset supports.",
            "VALIDATION_ERROR"
        );
    }

    const matched = expectedRaw === actualRaw;

    if (!matched) {
        return {
            result: "MISMATCHED",
            message: "The transferred amount does not match the expected amount.",
            comparison: {
                expectedAmount,
                actualAmount,
                expectedRecipient,
                actualRecipient,
                expectedAsset,
                matched: false
            },
            report
        };
    }

    if (
        report.confirmations < report.requiredConfirmations
    ) {
        return {
            result: "CONFIRMING",
            message: "Payment details match, but the required confirmations have not been reached.",
            comparison: {
                expectedAmount,
                actualAmount,
                expectedRecipient,
                actualRecipient,
                expectedAsset,
                matched: true
            },
            report
        };
    }

    return {
        result: "MATCHED",
        message: "Payment details match the blockchain record and confirmation requirement.",
        comparison: {
            expectedAmount,
            actualAmount,
            expectedRecipient,
            actualRecipient,
            expectedAsset,
            matched: true
        },
        report
    };
};