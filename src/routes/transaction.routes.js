import express from "express";

import {
    verifyTransactionController,
    matchPaymentController,
    tokenSecurityController
} from "../controllers/transaction.controller.js";

const router = express.Router();

router.post("/verify", verifyTransactionController);

router.post("/match", matchPaymentController);

router.post("/security-check", tokenSecurityController);

export default router;