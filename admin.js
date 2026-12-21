const path = require("node:path");
const fs = require("node:fs");
const readline = require("node:readline/promises");
const { stdin, stdout } = require("node:process");
const os = require("node:os");
const crypto = require("node:crypto");

if (fs.existsSync(path.join(__dirname, ".env"))) {
  for (const line of fs.readFileSync(path.join(__dirname, ".env"), "utf8").split(/\r?\n/)) {
    const match = line.match(/^([A-Z0-9_]+)=(.*)$/);
    if (match && !process.env[match[1]]) process.env[match[1]] = match[2].replace(/^["']|["']$/g, "");
  }
}

const api = require("./api");
const rl = readline.createInterface({ input: stdin, output: stdout });
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

async function confirm(action, subject) {
  const answer = await rl.question(`Confirm ${action} for ${subject} by typing "${action}": `);
  if (answer !== action) {
    console.error("Confirmation did not match; no changes made.");
    process.exitCode = 1;
    return false;
  }
  return true;
}

async function main() {
  const [resource, action, resourceId, ...details] = process.argv.slice(2);
  await api.ensureSchema();
  const sql = api.getSql();
  const operator = process.env.OPERATOR_NAME || os.userInfo().username;

  if (resource === "identity" && ["approve", "reject"].includes(action) && resourceId) {
    if (!UUID_PATTERN.test(resourceId)) throw new Error("A valid user ID is required");
    const [user] = await sql`SELECT id, identifier, kyc_status FROM users WHERE id=${resourceId}`;
    if (!user || user.kyc_status !== "pending") throw new Error("Account not found or identity review is not pending");
    if (!await confirm(action, `${user.identifier} (${user.id})`)) return;
    const status = action === "approve" ? "approved" : "rejected";
    const now = new Date();
    const [updated] = await sql`
      WITH updated AS (
        UPDATE users SET kyc_status=${status}, updated_at=${now}
        WHERE id=${user.id} AND kyc_status='pending'
        RETURNING id
      ), logged AS (
        INSERT INTO operator_reviews (id, resource_type, resource_id, decision, operator, created_at)
        SELECT ${crypto.randomUUID()}, 'identity', id::text, ${status}, ${operator}, ${now} FROM updated
        RETURNING id
      )
      SELECT id FROM updated
    `;
    if (!updated) throw new Error("Identity review was already completed");
    console.log(`Identity status set to ${status}.`);
    return;
  }

  if (resource === "withdrawal" && ["approve", "reject"].includes(action) && resourceId) {
    if (!UUID_PATTERN.test(resourceId)) throw new Error("A valid withdrawal request ID is required");
    const [request] = await sql`
      SELECT id, user_id, asset_id, amount, destination, status
      FROM withdrawal_requests WHERE id=${resourceId}
    `;
    if (!request || request.status !== "pending") throw new Error("Withdrawal not found or is not pending");
    if (!await confirm(action, `${request.asset_id} ${request.amount} for account ${request.user_id}; destination ${request.destination}`)) return;
    const status = action === "approve" ? "approved_for_manual_processing" : "rejected";
    const now = new Date();
    const [updated] = await sql`
      WITH updated AS (
        UPDATE withdrawal_requests SET status=${status}
        WHERE id=${request.id} AND status='pending'
        RETURNING id
      ), logged AS (
        INSERT INTO operator_reviews (id, resource_type, resource_id, decision, operator, created_at)
        SELECT ${crypto.randomUUID()}, 'withdrawal', id::text, ${status}, ${operator}, ${now} FROM updated
        RETURNING id
      )
      SELECT id FROM updated
    `;
    if (!updated) throw new Error("Withdrawal review was already completed");
    console.log(`Withdrawal status set to ${status}. No transfer was executed.`);
    return;
  }

  if (resource === "deposit" && action === "record" && details.length === 6 && resourceId) {
    if (!UUID_PATTERN.test(resourceId)) throw new Error("A valid user ID is required");
    const [assetId, network, amount, depositAddress, transactionHash, usdValue] = details;
    const [user] = await sql`SELECT id, identifier FROM users WHERE id=${resourceId}`;
    if (!user) throw new Error("Customer account not found");
    if (!/^[A-Z0-9_]{2,30}$/.test(assetId) ||
      !/^[a-zA-Z0-9_-]{2,40}$/.test(network) ||
      !/^[0-9]+(?:\.[0-9]{1,18})?$/.test(amount) || Number(amount) <= 0 ||
      depositAddress.length < 8 || depositAddress.length > 200 ||
      transactionHash.length < 16 || transactionHash.length > 200 ||
      /[\r\n]/.test(depositAddress + transactionHash) ||
      !/^[0-9]+(?:\.[0-9]{1,2})?$/.test(usdValue) || Number(usdValue) < 20) {
      throw new Error("Deposit details are invalid");
    }
    const usdValueCents = Math.round(Number(usdValue) * 100);
    if (!Number.isSafeInteger(usdValueCents)) throw new Error("Verified USD value is outside the supported range");
    const subject = `${assetId} ${amount} (~$${(usdValueCents / 100).toFixed(2)}) for ${user.identifier}; transaction ${transactionHash}`;
    if (!await confirm("record verified deposit", subject)) return;
    const depositId = crypto.randomUUID();
    const now = new Date();
    const [recorded] = await sql`
      WITH inserted AS (
        INSERT INTO deposit_events
          (id, user_id, asset_id, network, amount, deposit_address, transaction_hash,
           status, confirmations, usd_value_cents, created_at)
        VALUES (${depositId}, ${user.id}, ${assetId}, ${network}, ${amount}, ${depositAddress},
          ${transactionHash}, 'confirmed', 1, ${usdValueCents}, ${now})
        RETURNING id
      ), logged AS (
        INSERT INTO operator_reviews (id, resource_type, resource_id, decision, operator, created_at)
        SELECT ${crypto.randomUUID()}, 'deposit', id::text,
          'recorded_after_manual_chain_check', ${operator}, ${now} FROM inserted
        RETURNING id
      )
      SELECT id FROM inserted
    `;
    if (!recorded) throw new Error("Deposit could not be recorded");
    console.log(`Deposit ${depositId} recorded. Verify transaction details independently; no transfer was executed.`);
    return;
  }

  console.log([
    "Operator-only review commands:",
    "  npm run admin -- identity approve <user-id>",
    "  npm run admin -- identity reject <user-id>",
    "  npm run admin -- withdrawal approve <request-id>",
    "  npm run admin -- withdrawal reject <request-id>",
    "  npm run admin -- deposit record <user-id> <asset-id> <network> <amount> <deposit-address> <transaction-hash> <verified-usd-value>",
    "",
    "Review identity and compliance evidence independently. Deposit values must be independently verified and at least $20. Withdrawal approval records authorization for manual processing only; it never sends funds."
  ].join("\n"));
  process.exitCode = 2;
}

main()
  .catch(error => {
    console.error(error.message);
    process.exitCode = 1;
  })
  .finally(() => rl.close());
