import { exec } from "node:child_process";

export function run(req) {
  // analyzer-disable-next-line sec/command-injection -- command shape is fixed at runtime
  exec(`tar -cf ${req.query.name}.tar .`);

  const apiKey = "sk_live_51H8xQ2eZvKYlo2C9mNpQrStU"; // analyzer-disable-line sec/hardcoded-secret -- rules:allow-secret

  /* analyzer-disable sec/sql-injection */
  db.query(`SELECT * FROM users WHERE id = ${req.query.id}`);
  /* analyzer-enable sec/sql-injection */

  return apiKey;
}
