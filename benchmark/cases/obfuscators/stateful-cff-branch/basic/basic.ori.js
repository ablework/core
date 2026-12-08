function classify(n) {
  const out = n > 0 ? "pos:" + n : "nonpos:" + n;
  return "[" + out + "]";
}
console.log(classify(7), classify(-2));
