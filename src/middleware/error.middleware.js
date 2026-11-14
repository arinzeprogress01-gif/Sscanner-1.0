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

    return res.status(500).json({
        success: false,
        code: "INTERNAL_SERVER_ERROR",
        message: "An unexpected server error occurred."
    });
};
