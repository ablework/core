import { loadUser } from "./repository.js";

export async function handler(req, res) {
  const user = await loadUser("42");
  res.json(user);
}
