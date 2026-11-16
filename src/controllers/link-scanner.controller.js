import {
    submitUrlForScanning,
    getUrlAnalysis
} from "../services/link-scanner.service.js";

const handleError = (res, error) => {
    console.error("SAFE_SIGN LINK SCANNER ERROR:", error.message);

    return res.status(error.statusCode || 502).json({
        success: false,
        code: error.code || "THREAT_INTELLIGENCE_ERROR",
        message: error.message || "Link scanning is temporarily unavailable."
    });
};

export const scanLinkController = async (req, res) => {
    try {
        const report = await submitUrlForScanning(req.body?.url);

        return res.status(200).json({
            success: true,
            message: "URL submitted to VirusTotal for analysis.",
            report
        });
    } catch (error) {
        return handleError(res, error);
    }
};

export const getLinkAnalysisController = async (req, res) => {
    try {
        const report = await getUrlAnalysis(req.query?.analysisId);

        return res.status(200).json({
            success: true,
            message: "URL analysis retrieved.",
            report
        });
    } catch (error) {
        return handleError(res, error);
    }
};