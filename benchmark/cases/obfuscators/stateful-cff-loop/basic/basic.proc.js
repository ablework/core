function sumTo(n) {
  let i = 1;
  let total = 0;
  let st = 1;
  while (st !== 0) {
    switch (st) {
      case 1:
        st = i <= n ? 2 : 3;
        break;
      case 2:
        total += i;
        i += 1;
        st = 1;
        break;
      case 3:
        st = 0;
        break;
    }
  }
  return total;
}
console.log(sumTo(10));
