import express from "express";
import { walletSecurityController } from "../controllers/wallet-security.controller.js";

const router = express.Router();

router.post("/check", walletSecurityController);

export default router;