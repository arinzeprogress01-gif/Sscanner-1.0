
import express from "express";
import { inspectTransactionController } from "../controllers/sign-guard.controller.js";

const router = express.Router();

router.post("/inspect", inspectTransactionController);

export default router;
