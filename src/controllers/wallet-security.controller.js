import { checkWalletSecurity } from "../services/wallet-security.service.js";

export const walletSecurityController = async (req, res) => {
    try {
        const report = await checkWalletSecurity(req.body || {});

        return res.status(200).json({
            success: true,
            message: "Wallet security check completed.",
            report
        });
    } catch (error) {
        console.error("WALLET SECURITY ERROR:", error);

        const statusCodes = {
            VALIDATION_ERROR: 400,
            UNSUPPORTED_NETWORK: 400
        };

        const status = statusCodes[error.code] || 502;

        return res.status(status).json({
            success: false,
            code: error.code || "WALLET_SECURITY_PROVIDER_ERROR",
            message: status === 502
                ? "Wallet security provider is temporarily unavailable. Please try again."
                : error.message
        });
    }
};