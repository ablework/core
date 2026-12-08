function opaqueTest(x) {
  return 15 + (x | 0);
}
console.log(opaqueTest(7));
