function runStack(x) {
  var _s = [10, 20, 0];
  _s[2] = _s[0] + _s[1] + x;
  return _s[2] * 2;
}
console.log(runStack(5));
