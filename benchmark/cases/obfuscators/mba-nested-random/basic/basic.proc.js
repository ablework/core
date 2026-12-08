function nestedMba(a, b) {
  const x = a | 0;
  const y = b | 0;
  const s1 = (2 * (x | y) - (x ^ y)) | 0;
  const s2 = (3 * (x | y) - 2 * (x & y) - 2 * (x ^ y) + (x & y)) | 0;
  return s1 + s2;
}
console.log(nestedMba(17, 25));
