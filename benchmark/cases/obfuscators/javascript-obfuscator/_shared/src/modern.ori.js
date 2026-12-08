"use strict";

const source = {
  user: { name: "ada", roles: ["admin", "dev"] },
  count: 0,
};

const name = source.user?.name ?? "anonymous";
const { roles } = source.user;
const merged = { ...source.user, active: true };
const list = [...roles, "ops"];
const result = {
  name,
  count: source.count ?? 7,
  active: merged.active,
  list: list.join("|"),
};

console.log(JSON.stringify(result));
