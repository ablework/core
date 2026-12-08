import { execFile } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import jwt from "jsonwebtoken";
import axios from "axios";

export async function handler(req, res) {
  const { file, id } = req.query;

  execFile("git", ["status"]);

  db.query("SELECT * FROM users WHERE id = ?", [id]);

  const base = "/srv/app/data";
  const safeName = path.basename(file);
  fs.readFile(path.join(base, safeName), "utf8", () => {});

  await axios.get("https://api.example.com/users");
  res.redirect("/dashboard");

  crypto.createHash("sha256").update(safeName).digest("hex");
  jwt.verify(file, process.env.JWT_SECRET, { algorithms: ["HS256"] });
}
