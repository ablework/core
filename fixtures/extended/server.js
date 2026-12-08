import { exec } from "node:child_process";
import https from "node:https";
import xpath from "xpath";

export function handler(req, res) {
  const sessionToken = Math.random().toString(36).slice(2);
  new Promise(async (resolve) => resolve(sessionToken));

  try {
    run();
  } catch (error) {
    throw error;
  }

  switch (req.query.kind) {
    case "a":
      break;
    case "a":
      break;
  }

  https.request(url, { rejectUnauthorized: false });
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
  if (req.query.token === expectedToken) {
    grant();
  }

  db.users.findOne({ owner: req.query.owner });
  res.setHeader("X-Trace", req.query.trace);
  xpath.select(req.query.expression, document);

  exec(req.query.command);
}
