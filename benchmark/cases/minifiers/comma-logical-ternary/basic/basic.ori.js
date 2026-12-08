function run(x, flag) {
  let a = x + 1;
  let b = a * 2;
  if (flag) {
    console.log("flag");
  }
  return b + 3;
}
console.log(run(4, true), run(2, false));
