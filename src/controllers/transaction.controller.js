import { verifyTransaction } from "../services/transaction-verification.service.js";
import { matchPayment } from "../services/payment-match.service.js";
import { checkTokenSecurity } from "../services/token-security.service.js";

const handleError = (res, error) => {

    console.error("SAFE_SIGN ERROR:", error);
    const statusCodes = {
        VALIDATION_ERROR: 400,
        UNSUPPORTED_NETWORK: 400,
        TRANSACTION_NOT_FOUND: 404,
        RPC_NOT_CONFIGURED: 503,
        RPC_CHAIN_MISMATCH: 503
    };

    const status = statusCodes[error.code] || 502;

    return res.status(status).json({
        success: false,
        code: error.code || "BLOCKCHAIN_PROVIDER_ERROR",
        message: status === 502
            ? "Blockchain provider is temporarily unavailable. Please try again."
            : error.message
    });
};

export const verifyTransactionController = async (req, res) => {
    try {
        const report = await verifyTransaction(req.body || {});

        return res.status(200).json({
            success: true,
            message: "Transaction verification completed.",
            report
        });
    } catch (error) {
        return handleError(res, error);
    }
};

export const matchPaymentController = async (req, res) => {
    try {
        const result = await matchPayment(req.body || {});

        return res.status(200).json({
            success: true,
            message: "Payment comparison completed.",
            ...result
        });
    } catch (error) {
        return handleError(res, error);
    }
};

export const tokenSecurityController = async (req, res) => {
    try {
        const result = await checkTokenSecurity(req.body || {});

        return res.status(200).json({
            success: true,
            message: "Token security check completed.",
            report: result
        });
    } catch (error) {
        return handleError(res, error);
    }
};
