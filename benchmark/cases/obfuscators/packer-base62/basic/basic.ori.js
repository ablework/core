function compute(n) {
  let acc = 0;
  for (let i = 1; i <= n; i++) {
    acc += i * 2;
  }
  return "sum=" + acc;
}
console.log(compute(6));
