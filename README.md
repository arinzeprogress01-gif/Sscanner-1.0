# SafeSign Backend

SafeSign is a Node.js/Express backend for EVM transaction verification and payment matching.

## Stack

- Node.js (20+)
- Express
- viem
- Alchemy JSON-RPC endpoints

## Install and run

```cmd
npm install
copy .env.example .env
```

The uploaded repository's original `package-lock.json` did not include the declared `viem` dependency, so the stale lockfile was removed rather than shipping a lockfile that makes `npm ci` fail. Run `npm install` in your local project after the viem installation completes; commit the newly generated `package-lock.json` with `package.json`.

Fill the RPC URLs in `.env` locally. Do not commit `.env`.

```cmd
npm run dev
```

Production:

```cmd
npm start
```

## Environment

Set one RPC URL for each network enabled in the Alchemy app:

- `ETHEREUM_RPC_URL`
- `BASE_RPC_URL`
- `ARBITRUM_RPC_URL`
- `POLYGON_RPC_URL`
- `OP_MAINNET_RPC_URL`
- `ROBINHOOD_RPC_URL`

`WORLD_CHAIN_RPC_URL` is optional and retained because it existed in the supplied repository.

Alchemy endpoint URLs already contain the Alchemy API key. A separate `API_KEY` variable is not needed. Never put a real key in source files, command history, documentation, or GitHub.

Fallback URLs are optional. For meaningful failover, use an independent RPC provider rather than duplicating the primary Alchemy URL.

## API

Base URL (local): `http://localhost:8080`

### Health

`GET /health`

Example response:

```json
{
  "success": true,
  "status": "healthy",
  "service": "SafeSign Backend"
}
```

This is an application health check; it does not guarantee that every RPC provider is reachable.

### Verify a transaction

`POST /api/transactions/verify`

Header: `Content-Type: application/json`

```json
{
  "network": "ethereum",
  "transactionHash": "0xYOUR_64_CHARACTER_TRANSACTION_HASH"
}
```

Supported network names: `ethereum`, `base`, `arbitrum`, `polygon`, `op_mainnet`, `robinhood`, and optional `world_chain`.

### Match a payment

`POST /api/transactions/match`

Native currency example:

```json
{
  "network": "ethereum",
  "transactionHash": "0xYOUR_64_CHARACTER_TRANSACTION_HASH",
  "expectedAmount": "0.5",
  "expectedRecipient": "0xRECIPIENT_WALLET",
  "expectedAsset": "native"
}
```

ERC-20 example: set `expectedAsset` to the token contract address.

Amounts must be JSON strings to avoid floating-point precision loss.

## Verification behaviour

- `PENDING`: transaction is known but not mined.
- `CONFIRMING`: mined, but receipt availability or configured confirmation threshold is not yet satisfied.
- `SUCCESSFUL`: successful receipt and configured confirmation threshold reached.
- `FAILED`: receipt indicates reverted execution.
- Not found is returned as HTTP 404 only when the selected RPC reports a transaction-not-found condition.
- RPC/provider failures are not converted into transaction-not-found results.

The configured confirmation counts are policy thresholds, not universal finality guarantees. Review them for the value and risk profile of payments before production use.

## Native and token transfers

- Top-level native transfers are read from the transaction.
- Internal native transfers are requested through Alchemy tracing only on configured supported networks.
- The default `TRACE_ENABLED_NETWORKS` is `ethereum,polygon`. Trace API support is network- and plan-dependent. Alchemy documents Trace API access as requiring Pay-as-you-go or Enterprise. Confirm the selected app plan and network method availability before relying on internal-transfer coverage.
- If internal transfer tracing is unavailable or unsupported, a payment that may depend on an internal transfer is returned as `UNVERIFIABLE`, not incorrectly marked mismatched.
- ERC-20 Transfer logs are decoded and matching transfers to the expected recipient are aggregated using raw integer amounts (`BigInt`).
- If token decimals cannot be read, the payment is `UNVERIFIABLE`; the raw transfer data remains in the report.
- Native internal transfer tracing is not the same as proof that a merchant or order is legitimate.

## Rate limiting

The API has a per-IP in-memory rate limit, defaulting to 40 requests per 60 seconds. This protects a single running instance. If deploying multiple backend instances, use a shared store such as Redis for globally consistent limits.

Configure with:

- `RATE_LIMIT_WINDOW_MS`
- `RATE_LIMIT_MAX`

## Security and deployment

- Keep `.env` local and excluded by `.gitignore`.
- Configure RPC URLs and CORS origins in Render environment settings.
- Set `CORS_ORIGIN` to the exact deployed frontend origin(s) in production; avoid `*`.
- Do not expose Alchemy endpoints or keys in frontend bundles.
- Never store wallet private keys or seed phrases in this backend.
- Do not commit credentials in console scripts or examples.

## Useful commands

```cmd
npm ls viem
npm run check:syntax
npm test
```
