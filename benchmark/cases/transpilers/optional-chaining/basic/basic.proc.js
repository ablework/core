function readUser(user, t, a, k, cb) {
  var _a;
  const x = (_a = user) === null || _a === void 0 ? void 0 : _a.name;
  const y = t.profile == null ? void 0 : t.profile.avatar;
  const z = a == null ? void 0 : a[k];
  const w = cb == null ? void 0 : cb(1, 2);
  return [x, y, z, w];
}
console.log(readUser({ name: "Ada" }, { profile: { avatar: "a.png" } }, { k: 42 }, "k", function (x, y) { return x + y; }));
