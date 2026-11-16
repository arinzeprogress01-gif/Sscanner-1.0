const VIRUSTOTAL_BASE_URL = "https://www.virustotal.com/api/v3";

const createError = (message, statusCode = 502, code = "THREAT_INTELLIGENCE_ERROR") => {
    const error = new Error(message);
    error.statusCode = statusCode;
    error.code = code;
    return error;
};

const getApiKey = () => {
    const key = process.env.VIRUS_API_KEY;

    if (!key) {
        throw createError(
            "VirusTotal API key is not configured.",
            503,
            "SCANNER_NOT_CONFIGURED"
        );
    }

    return key;
};

const validateUrl = (value) => {
    if (typeof value !== "string" || !value.trim()) {
        throw createError("A URL is required.", 400, "VALIDATION_ERROR");
    }

    if (value.length > 2048) {
        throw createError("URL is too long.", 400, "VALIDATION_ERROR");
    }

    let parsed;

    try {
        parsed = new URL(value.trim());
    } catch {
        throw createError(
            "Enter a complete valid URL, including https:// or http://.",
            400,
            "VALIDATION_ERROR"
        );
    }

    if (!["http:", "https:"].includes(parsed.protocol)) {
        throw createError(
            "Only HTTP and HTTPS URLs can be scanned.",
            400,
            "VALIDATION_ERROR"
        );
    }

    if (parsed.username || parsed.password) {
        throw createError(
            "URLs containing embedded usernames or passwords cannot be submitted.",
            400,
            "VALIDATION_ERROR"
        );
    }

    return parsed.toString();
};

const virusTotalRequest = async (url, options = {}) => {
    const response = await fetch(url, {
        ...options,
        headers: {
            accept: "application/json",
            "x-apikey": getApiKey(),
            ...options.headers
        },
        signal: AbortSignal.timeout(20000)
    });

    const data = await response.json().catch(() => ({}));

    if (!response.ok) {
        const statusCode = response.status === 429
            ? 429
            : response.status === 401 || response.status === 403
                ? 503
                : 502;

        throw createError(
            response.status === 429
                ? "VirusTotal request limit reached. Please try again later."
                : response.status === 401 || response.status === 403
                    ? "VirusTotal rejected the API credentials or access."
                    : data.error?.message || "VirusTotal could not process the request.",
            statusCode,
            response.status === 429
                ? "SCANNER_RATE_LIMITED"
                : "THREAT_INTELLIGENCE_ERROR"
        );
    }

    return data;
};

const summarizeAnalysis = (analysis) => {
    const attributes = analysis?.data?.attributes;

    if (!attributes) {
        throw createError("VirusTotal returned an incomplete analysis.");
    }

    const stats = attributes.stats || {};
    const malicious = Number(stats.malicious || 0);
    const suspicious = Number(stats.suspicious || 0);
    const harmless = Number(stats.harmless || 0);
    const undetected = Number(stats.undetected || 0);
    const timeout = Number(stats.timeout || 0);

    const status = attributes.status || "queued";

    let verdict = "ANALYSIS_PENDING";

    if (status === "completed") {
        if (malicious > 0) {
            verdict = "MALICIOUS";
        } else if (suspicious > 0) {
            verdict = "SUSPICIOUS";
        } else {
            verdict = "NO_KNOWN_THREATS";
        }
    }

    const results = attributes.results || {};

    const detections = Object.entries(results)
        .filter(([, result]) =>
            ["malicious", "suspicious"].includes(result?.category)
        )
        .slice(0, 10)
        .map(([engine, result]) => ({
            engine,
            category: result.category,
            result: result.result || null
        }));

    return {
        analysisId: analysis.data.id,
        status,
        verdict,
        statistics: {
            malicious,
            suspicious,
            harmless,
            undetected,
            timeout,
            total: malicious + suspicious + harmless + undetected + timeout
        },
        detections,
        lastAnalysisDate: attributes.date
            ? new Date(attributes.date * 1000).toISOString()
            : null
    };
};

export const submitUrlForScanning = async (inputUrl) => {
    const url = validateUrl(inputUrl);

    const body = new URLSearchParams({ url });

    const data = await virusTotalRequest(
        `${VIRUSTOTAL_BASE_URL}/urls`,
        {
            method: "POST",
            headers: {
                "content-type": "application/x-www-form-urlencoded"
            },
            body
        }
    );

    const analysisId = data.data?.id;

    if (!analysisId) {
        throw createError("VirusTotal did not return an analysis ID.");
    }

    return {
        submittedUrl: url,
        ...await getUrlAnalysis(analysisId)
    };
};

export const getUrlAnalysis = async (analysisId) => {
    if (
        typeof analysisId !== "string" ||
        !/^[A-Za-z0-9_+=:/-]{8,512}$/.test(analysisId)
    ) {
        throw createError(
            "A valid analysis ID is required.",
            400,
            "VALIDATION_ERROR"
        );
    }

    const data = await virusTotalRequest(
        `${VIRUSTOTAL_BASE_URL}/analyses/${encodeURIComponent(analysisId)}`
    );

    return summarizeAnalysis(data);
};