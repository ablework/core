function mbaMath(a, b) {
  const x = a | 0;
  const y = b | 0;
  const sum = ((x ^ y) + 2 * (x & y)) | 0;
  const sum2 = ((x | y) + (x & y)) | 0;
  const xor2 = ((x | y) - (x & y)) | 0;
  return sum + sum2 + xor2;
}
console.log(mbaMath(13, 29));
