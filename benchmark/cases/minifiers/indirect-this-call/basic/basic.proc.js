const ns = { tag: "global", fn(x) { return (this?.tag ?? "unbound") + ":" + x; } };
function run() {
  return (0, ns.fn)("ok");
}
console.log(run());
