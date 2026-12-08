import { loadUser } from "./repository.js";

export async function handler(req, res) {
  const user = await loadUser(req.query.id);
  res.json(user);
}
