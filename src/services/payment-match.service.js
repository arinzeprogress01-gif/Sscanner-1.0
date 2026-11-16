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

const buildComparison = ({
    expectedAmount,
    actualAmount,
    expectedRecipient,
    actualRecipient,
    expectedAsset,
    matched
}) => ({
    expectedAmount,
    actualAmount,
    expectedRecipient,
    actualRecipient,
    expectedAsset,
    matched
});

export const matchPayment = async ({
    network,
    transactionHash,
    expectedAmount,
    expectedRecipient,
    expectedAsset
}) => {
    if (!isValidAmount(expectedAmount)) {
        throw getError(
            "Enter a valid positive expected payment amount.",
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

    if (report.transactionStatus === "FAILED") {
        return {
            result: "MISMATCHED",
            message: "The transaction failed on the blockchain.",
            report
        };
    }

    if (report.executionStatus !== "SUCCESSFUL") {
        return {
            result: "CONFIRMING",
            message: "The transaction is mined, but its execution receipt is not yet available.",
            report
        };
    }

    const nativeAsset = expectedAsset.toLowerCase() === "native";

    let actualRaw = 0n;
    let decimals = 18;
    let actualAmount = "0";
    let actualRecipient = null;

    if (nativeAsset) {
        const matchingTransfers = (
            report.nativeTransfers || []
        ).filter(
            (transfer) =>
                normalizeAddress(transfer.to) ===
                normalizeAddress(expectedRecipient)
        );

        const recipients = [
            ...new Set((report.nativeTransfers || [])
                .map((transfer) => transfer.to)
                .filter(Boolean))
        ];

        actualRecipient = recipients.length === 1
            ? recipients[0]
            : recipients.length > 1
                ? "MULTIPLE"
                : null;

        if (
            matchingTransfers.length === 0 &&
            report.traceStatus !== "AVAILABLE" &&
            normalizeAddress(report.recipient) !==
            normalizeAddress(expectedRecipient)
        ) {
            return {
                result: "UNVERIFIABLE",
                message: "Internal native transfers could not be checked on this network or through the current trace provider.",
                report
            };
        }

        actualRaw = matchingTransfers.reduce(
            (total, transfer) =>
                total + BigInt(transfer.rawAmount),
            0n
        );

        actualAmount = formatUnits(actualRaw, decimals);
    } else {
        const matchingTransfers = (
            report.tokenTransfers || []
        ).filter(
            (transfer) =>
                normalizeAddress(transfer.tokenAddress) ===
                normalizeAddress(expectedAsset) &&
                normalizeAddress(transfer.to) ===
                normalizeAddress(expectedRecipient)
        );
        
        const assetTransfers = (report.tokenTransfers || []).filter(
            (transfer) =>
                normalizeAddress(transfer.tokenAddress) ===
                normalizeAddress(expectedAsset)
        );

        const recipients = [
            ...new Set(assetTransfers.map((transfer) => transfer.to).filter(Boolean))
        ];

        actualRecipient = recipients.length === 1
            ? recipients[0]
            : recipients.length > 1
                ? "MULTIPLE"
                : null;
        // Do not accept a token merely because its symbol says USDT.
        if (
            matchingTransfers.some(
                (transfer) => transfer.authenticity === "FAKE"
            )
        ) {
            return {
                result: "MISMATCHED",
                message: "This payment uses a token contract identified as fraudulent.",
                assetAuthenticity: "FAKE",
                report
            };
        }

        if (
            matchingTransfers.some(
                (transfer) =>
                    transfer.authenticity !== "VERIFIED" &&
                    transfer.isTrusted !== true
            )
        ) {
            const authenticity =
                matchingTransfers[0].authenticity || "UNVERIFIED";

            return {
                result: "UNVERIFIABLE",
                message: authenticity === "UNVERIFIED"
                    ? "The token contract has not been established as authentic in SafeSign's trusted-token registry."
                    : "SafeSign could not establish the authenticity of this token contract.",
                assetAuthenticity: authenticity,
                report
            };
        }

        if (matchingTransfers.length === 0) {
            actualRaw = 0n;
            actualAmount = "0";
        } else {
            const tokenDecimals = matchingTransfers[0].decimals;

            if (
                tokenDecimals === null ||
                tokenDecimals === undefined ||
                matchingTransfers.some(
                    (transfer) =>
                        transfer.decimals !== tokenDecimals
                )
            ) {
                return {
                    result: "UNVERIFIABLE",
                    message: "Token precision could not be verified. The raw on-chain amount is available for manual review.",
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

    const comparison = buildComparison({
        expectedAmount,
        actualAmount,
        expectedRecipient,
        actualRecipient,
        expectedAsset,
        matched
    });

    // Never return MATCHED before the required confirmations.
    if (
        report.transactionStatus !== "SUCCESSFUL" ||
        report.confirmations < report.requiredConfirmations
    ) {
        return {
            result: "CONFIRMING",
            message: matched
                ? "Payment details currently match. Waiting for the required blockchain confirmations."
                : "Payment details do not currently match. Waiting for the required blockchain confirmations before a final result.",
            comparison,
            report
        };
    }

    return {
        result: matched ? "MATCHED" : "MISMATCHED",
        message: matched
            ? "Payment details match the blockchain record and confirmation requirement."
            : "The transferred amount or asset does not match the expected payment.",
        comparison,
        report
    };
};