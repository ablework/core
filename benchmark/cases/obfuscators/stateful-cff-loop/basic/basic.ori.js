function sumTo(n) {
  let total = 0;
  for (let i = 1; i <= n; i += 1) total += i;
  return total;
}
console.log(sumTo(10));
