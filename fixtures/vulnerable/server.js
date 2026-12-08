import { exec, execFile } from "node:child_process";
import fs from "node:fs";
import crypto from "node:crypto";
import jwt from "jsonwebtoken";
import axios from "axios";

const apiKey = "sk_live_51H8xQ2eZvKYlo2C9mNpQrStU"; // rules:allow-secret
const jwtSecret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYz9Q2vLm";

export async function handler(req, res) {
  const { cmd, file, url, id, redirect, html } = req.query;
  const payload = JSON.parse(req.body);

  exec(`tar -cf ${cmd}.tar .`);
  execFile("git", [cmd], { shell: true });
  new Function(cmd);

  db.query(`SELECT * FROM users WHERE id = ${id}`);
  fs.readFile(file, "utf8", () => {});
  await axios.get(url);
  res.redirect(redirect);

  const element = document.getElementById("output");
  element.innerHTML = html;
  document.write(html);

  crypto.createHash("md5").update(cmd).digest("hex");
  jwt.verify(cmd, jwtSecret);

  const settings = {};
  settings[payload.key] = payload.value;
  Object.assign({}, payload);
}
