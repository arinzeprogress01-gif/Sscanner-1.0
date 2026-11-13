import { isAddress, isHex } from "viem";

export const isValidTransactionHash = (hash) => {
    return (
        typeof hash === "string" &&
        /^0x[a-fA-F0-9]{64}$/.test(hash)
    );
};

export const isValidWalletAddress = (address) => {
    return typeof address === "string" && isAddress(address);
};

export const isValidAmount = (amount) => {
    return (
        typeof amount === "string" &&
        /^(?:0|[1-9]\d*)(?:\.\d+)?$/.test(amount) &&
        Number(amount) > 0
    );
};

export const normalizeAddress = (address) => {
    return address?.toLowerCase() || null;
};

export const getError = (message, code) => {
    const error = new Error(message);
    error.code = code;
    return error;
};