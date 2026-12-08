function classify(n) {
  let out = "";
  let state = 10;
  while (state !== 99) {
    switch (state) {
      case 10:
        state = n > 0 ? 20 : 30;
        break;
      case 20:
        out = "pos:" + n;
        state = 40;
        break;
      case 30:
        out = "nonpos:" + n;
        state = 40;
        break;
      case 40:
        out = "[" + out + "]";
        state = 99;
        break;
    }
  }
  return out;
}
console.log(classify(7), classify(-2));
