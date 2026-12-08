function mix4(p, q, r, s) {
  const w = p | 0;
  const x = q | 0;
  const y = r | 0;
  const z = s | 0;
  return (((w ^ x) + 2 * (w & x)) + ((y | z) - (y & z))) | 0;
}
