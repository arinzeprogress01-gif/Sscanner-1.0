
export const errorMiddleware = (error, req, res, next) => {
    if (res.headersSent) return next(error);

    if (error instanceof SyntaxError && error.status === 400 && "body" in error) {
        return res.status(400).json({
            success: false,
            code: "INVALID_JSON",
            message: "Request body contains invalid JSON."
        });
    }

    if (error.type === "entity.too.large") {
        return res.status(413).json({
            success: false,
            code: "PAYLOAD_TOO_LARGE",
            message: "Request body exceeds the allowed size."
        });
    }

    const errorMap = {
        VALIDATION_ERROR: 400,
        INVALID_ADDRESS: 400,
        INVALID_TRANSACTION_HASH: 400,
        UNSUPPORTED_NETWORK: 400,
        CHAIN_MISMATCH: 400,
        TRANSACTION_NOT_FOUND: 404,
        RPC_NOT_CONFIGURED: 503,
        RPC_ERROR: 503,
        RPC_UNAVAILABLE: 503,
        RATE_LIMIT_EXCEEDED: 429,
        UNAUTHORIZED: 401,
        FORBIDDEN: 403
    };

    const statusCode = errorMap[error.code] || 500;

    if (statusCode >= 500) {
        console.error("SERVER ERROR:", error);
    }

    return res.status(statusCode).json({
        success: false,
        code: error.code || "INTERNAL_SERVER_ERROR",
        message: statusCode === 500
            ? "An unexpected server error occurred."
            : error.message
    });
};
