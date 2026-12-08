function calcTotal(...args) {
  args[2] = args[0] + args[1];
  args[3] = args[2] * 3;
  return args[3];
}
console.log(calcTotal(4, 10));
