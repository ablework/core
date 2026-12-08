function gamba_fn(a, b, c) {
  const x = a | 0;
  const y = b | 0;
  const z = c | 0;
  return ((Math.imul(x, y) + z) | 0) ^ ((x + 2) | 0);
}
