function readUser(user, t, a, k, cb) {
  const x = user?.name;
  const y = t.profile?.avatar;
  const z = a?.[k];
  const w = cb?.(1, 2);
  return [x, y, z, w];
}
console.log(readUser({ name: "Ada" }, { profile: { avatar: "a.png" } }, { k: 42 }, "k", (x, y) => x + y));
