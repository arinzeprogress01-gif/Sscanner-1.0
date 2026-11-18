import { inspectTransaction } from "../services/sign-guard.service.js";

export const inspectTransactionController = async (req, res, next) => {
    try {
        const report = await inspectTransaction(req.body);

        return res.status(200).json({
            success: true,
            message: "Transaction inspection completed.",
            report
        });
    } catch (error) {
        console.error("SIGN GUARD ERROR:", error);
        next(error);
    }
};