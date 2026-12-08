function exFlow(x) {
  let res = 0;
  let s = 1;
  while (s !== 4) {
    try {
      switch (s) {
        case 1:
          res = x + 1;
          throw 2;
        case 2:
          res = res * 3;
          throw 3;
        case 3:
          res = res - 2;
          throw 4;
      }
    } catch (e) {
      s = e;
    }
  }
  return res;
}
console.log(exFlow(5));
