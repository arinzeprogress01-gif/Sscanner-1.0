
const TENDERLY_BASE_URL = "https://api.tenderly.co/api/v1";

export const simulateWithTenderly = async ({ transaction, chainId }) => {
    const account = process.env.TENDERLY_ACCOUNT;
    const project = process.env.TENDERLY_PROJECT_ID;
    const accessKey = process.env.TENDERLY_ACCESS_KEY;

    if (!account || !project || !accessKey) {
        return {
            status: "NOT_CONFIGURED",
            message: "Tenderly credentials are not configured."
        };
    }

    if (!transaction?.from || !transaction?.to) {
        return {
            status: "INSUFFICIENT_INPUT",
            message: "Sender and recipient are required."
        };
    }

    const body = {
        network_id: String(chainId),
        from: transaction.from,
        to: transaction.to,
        input: transaction.data || "0x",
        value: String(transaction.value ?? "0"),
        save: false,
        save_if_fails: true,
        simulation_type: "full"
    };

    if (transaction.gas) body.gas = Number(transaction.gas);
    if (transaction.gasPrice) body.gas_price = String(transaction.gasPrice);

    try {
        const response = await fetch(
            `${TENDERLY_BASE_URL}/account/${account}/project/${project}/simulate`,
            {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    "X-Access-Key": accessKey
                },
                body: JSON.stringify(body),
                signal: AbortSignal.timeout(25000)
            }
        );

        const data = await response.json();

        if (!response.ok) {
            return {
                status: "UNAVAILABLE",
                message: data.error?.message || data.message || `Tenderly returned ${response.status}`
            };
        }

        const transactionResult = data.transaction || {};
        const simulationResult = data.simulation || {};

        return {
            status: transactionResult.status === true
                ? "SUCCESS"
                : transactionResult.status === false
                    ? "REVERTED"
                    : "COMPLETED",
            provider: "Tenderly",
            simulationId: simulationResult.id || null,
            gasUsed: transactionResult.gas_used ?? null,
            error: transactionResult.error_info?.error_message || null,
            assetChanges: transactionResult.transaction_info?.asset_changes || [],
            balanceChanges: transactionResult.transaction_info?.balance_changes || [],
            raw: data
        };
    } catch (error) {
        return {
            status: "UNAVAILABLE",
            message: error.name === "TimeoutError"
                ? "Tenderly simulation timed out."
                : error.message
        };
    }
};
