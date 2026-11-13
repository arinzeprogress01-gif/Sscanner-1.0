import express from "express";
import cors from "cors";

import transactionRoutes from "./routes/transaction.routes.js";

const app = express();

const allowedOrigins = (process.env.CORS_ORIGIN || "*")
    .split(",")
    .map((origin) => origin.trim());

app.use(cors({
    origin: allowedOrigins.includes("*")
        ? "*"
        : allowedOrigins
}));

app.use(express.json({ limit: "20kb" }));

app.get("/", (req, res) => {
    res.status(200).json({
        success: true,
        message: "SafeSign API is running.",
        version: "1.0.0",
        endpoints: {
            verify: "POST /api/transactions/verify",
            match: "POST /api/transactions/match"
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

app.use("/api/transactions", transactionRoutes);

app.use((req, res) => {
    res.status(404).json({
        success: false,
        message: "Requested API endpoint does not exist."
    });
});

export default app;