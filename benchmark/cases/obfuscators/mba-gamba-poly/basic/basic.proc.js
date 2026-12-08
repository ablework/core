function gamba_fn(a, b, c) {
  const x = a | 0;
  const y = b | 0;
  const z = c | 0;
  const u = ((Math.imul(x, y) ^ z) + 2 * (Math.imul(x, y) & z)) | 0;
  const v = Math.imul(-1431655765, Math.imul(3, x) + 6) | 0;
  return u ^ v;
}
