import express from "express";
import cors from "cors";

import transactionRoutes from "./routes/transaction.routes.js";
import { apiRateLimiter } from "./middleware/rate-limit.middleware.js";
import { errorMiddleware } from "./middleware/error.middleware.js";
import linkScannerRoutes from "./routes/link-scanner.routes.js";
import walletSecurityRoutes from "./routes/wallet-security.routes.js";
import signGuardRoutes from "./routes/sign-guard.routes.js";


const app = express();

// Render runs behind a proxy. Trust one proxy hop for client IP rate limits.
app.set("trust proxy", 1);

const corsSetting = process.env.CORS_ORIGIN ??
    (process.env.NODE_ENV === "production" ? "" : "*");

const allowedOrigins = corsSetting
    .split(",")
    .map((origin) => origin.trim())
    .filter(Boolean);

app.use(cors({
    origin: allowedOrigins.includes("*") ? "*" : allowedOrigins
}));

app.use(express.json({ limit: "20kb" }));

app.get("/", (req, res) => {
    res.status(200).json({
        success: true,
        message: "SafeSign API is running.",
        version: "1.0.0",
        endpoints: {
            health: "GET /health",
            verify: "POST /api/transactions/verify",
            match: "POST /api/transactions/match",
            tokenSecurity: "POST /api/transactions/security-check",
            linksScan: "POST /api/links/scan",
            linksAnalysis: "GET /api/links/analysis?analysisId=...",
            walletSecurity: "POST /api/wallet/check",
            signGuard: "POST /api/sign-guard/inspect"
        }
    });
});

app.get("/health", (req, res) => {
    res.status(200).json({
        success: true,
        status: "healthy",
        service: "SafeSign Backend"
    });
});

app.use("/api", apiRateLimiter);
app.use("/api/transactions", transactionRoutes);
app.use("/api/links", linkScannerRoutes);
app.use("/api/wallet", walletSecurityRoutes);
app.use("/api/sign-guard", signGuardRoutes);

app.use((req, res) => {
    res.status(404).json({
        success: false,
        code: "ROUTE_NOT_FOUND",
        message: "Requested API endpoint does not exist."
    });
});

app.use(errorMiddleware);

export default app;
