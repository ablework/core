function mbaAdd(a, b) {
  const x = a | 0;
  const y = b | 0;
  const t1 = x ^ y;
  const t2 = 2 * (x & y);
  return (t1 + t2) | 0;
}
