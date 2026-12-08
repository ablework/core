function calc(x) {
  var _ops = {};
  _ops.add = function (a, b) { return a + b; };
  _ops.mul = function (a, b) { return a * b; };
  return _ops.mul(_ops.add(x, 3), 4);
}
console.log(calc(5));
