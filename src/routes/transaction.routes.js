import express from "express";

import {
    verifyTransactionController,
    matchPaymentController
} from "../controllers/transaction.controller.js";

const router = express.Router();

router.post("/verify", verifyTransactionController);

router.post("/match", matchPaymentController);

export default router;