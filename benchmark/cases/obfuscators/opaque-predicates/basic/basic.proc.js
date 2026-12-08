function opaqueTest(x, s) {
  const n = x | 0;
  let r = 0;
  if ((n * (n + 1)) % 2 === 0) {
    r += 10;
  } else {
    r += 999;
  }
  if (typeof s === "string" || typeof s !== "string") {
    r += 5;
  } else {
    r += 888;
  }
  if ((n & 1) !== (n & 1)) {
    r += 777;
  }
  return r + n;
}
console.log(opaqueTest(7, "hi"));
