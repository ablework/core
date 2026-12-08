function handle(a, b) {
  var c = void 0, d = 1e3;
  typeof a < "u" && (c = a + d);
  !(b === 0) ? (c = (c || 0) + b) : (c = -1);
  return d = d + 1, c + d;
}
console.log(handle(5, 2), handle(undefined, 0));
