const requestWindows = new Map();

const WINDOW_MS = Number(process.env.RATE_LIMIT_WINDOW_MS) || 60_000;
const MAX_REQUESTS = Number(process.env.RATE_LIMIT_MAX) || 40;

export const apiRateLimiter = (req, res, next) => {
    const now = Date.now();
    const key = req.ip || req.socket.remoteAddress || "unknown";
    let record = requestWindows.get(key);

    if (!record || now >= record.resetAt) {
        record = { count: 0, resetAt: now + WINDOW_MS };
    }

    record.count += 1;
    requestWindows.set(key, record);

    if (requestWindows.size > 10_000) {
        for (const [ip, entry] of requestWindows) {
            if (now >= entry.resetAt) requestWindows.delete(ip);
        }
    }

    res.set("RateLimit-Limit", String(MAX_REQUESTS));
    res.set("RateLimit-Remaining", String(Math.max(0, MAX_REQUESTS - record.count)));
    res.set("RateLimit-Reset", String(Math.ceil(record.resetAt / 1000)));

    if (record.count > MAX_REQUESTS) {
        const retryAfter = Math.max(1, Math.ceil((record.resetAt - now) / 1000));
        res.set("Retry-After", String(retryAfter));

        return res.status(429).json({
            success: false,
            code: "RATE_LIMIT_EXCEEDED",
            message: "Too many API requests. Please try again later.",
            retryAfterSeconds: retryAfter
        });
    }

    return next();
};
