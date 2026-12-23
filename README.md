# Global X Crypto

A Vercel-ready app for cryptocurrency reference rates in local currencies, account access, and verified wallet operations. The converter is informational only: the app has no trading, order execution, bots, or automatic transfers.

## Local development

Requires Node.js 22 or newer and a Neon Postgres database.

```sh
cp .env.example .env
npm install
npm start
```

Set `DATABASE_URL` to a Neon connection string before using account or wallet APIs. Market rates come from CoinGecko; if that service is unreachable, the app reports rates as unavailable rather than using sample prices.

## Deploy to Vercel

Import this repository into Vercel and add the environment variables below in the project settings. Vercel routes `/api/*` to the serverless handler in `api/index.js`; Neon provides persistent storage.

Required variables:

- `DATABASE_URL`: Neon Postgres connection string.
- `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, `TWILIO_VERIFY_SERVICE_SID`: Twilio Verify credentials for email/SMS sign-in and withdrawal verification.
- `FIREBASE_API_KEY`: Firebase Web API key used by the server to verify Google ID tokens. Enable Google in Firebase Authentication and add the app's domains to Authorized domains.
- `FIREBLOCKS_API_KEY`, `FIREBLOCKS_API_PRIVATE_KEY`: custody credentials. Optionally set `FIREBLOCKS_API_BASE_URL`; use `https://sandbox-api.fireblocks.io` for testing.

New accounts remain pending identity review. An operator must independently verify identity before enabling custody or withdrawal functionality:

```sh
npm run admin -- identity approve <user-id>
npm run admin -- identity reject <user-id>
npm run admin -- withdrawal approve <request-id>
npm run admin -- withdrawal reject <request-id>
npm run admin -- deposit record <user-id> <asset-id> <network> <amount> <deposit-address> <transaction-hash> <verified-usd-value>
```

Withdrawal approval authorizes manual processing only; it does not transfer funds. Verify deposits independently on the relevant blockchain before recording them. Never commit `.env` or provider credentials.
