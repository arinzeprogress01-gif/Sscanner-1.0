import { getBlockchainTransaction } from "./blockchain.service.js";

import { isValidTransactionHash, getError } from "../utils/transaction.utils.js";

export const verifyTransaction = async ({
    network,
    transactionHash
}) => {
    if (!network || typeof network !== "string") {
        throw getError("Blockchain network is required.", "VALIDATION_ERROR");
    }

    if (!isValidTransactionHash(transactionHash)) {
        throw getError("A valid transaction hash is required.", "VALIDATION_ERROR");
    }

    return await getBlockchainTransaction(
        network.toLowerCase(),
        transactionHash
    );
};