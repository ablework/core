function mbaMath(a, b) {
  const x = a | 0;
  const y = b | 0;
  return ((x + y) | 0) + ((x + y) | 0) + ((x ^ y) | 0);
}
console.log(mbaMath(13, 29));
