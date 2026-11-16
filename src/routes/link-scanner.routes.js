import express from "express";

import {
    scanLinkController,
    getLinkAnalysisController
} from "../controllers/link-scanner.controller.js";

const router = express.Router();

router.post("/scan", scanLinkController);
router.get("/analysis", getLinkAnalysisController);

export default router;