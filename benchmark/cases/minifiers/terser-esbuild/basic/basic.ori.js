function handle(a, b) {
  let c;
  const d = 1000;
  if (typeof a !== "undefined") c = a + d;
  c = b !== 0 ? (c || 0) + b : -1;
  return c + (d + 1);
}
console.log(handle(5, 2), handle(undefined, 0));
