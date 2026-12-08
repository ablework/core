const ns = { tag: "global", fn(x) { return (this?.tag ?? "unbound") + ":" + x; } };
function run() {
  const f = ns.fn;
  return f("ok");
}
console.log(run());
