(function() {
  function _calc(op, a, b) {
    switch (op) {
      case 0: return a + b;
      case 1: return a * b;
      case 2: return a - b;
    }
  }
  function _glob(name) {
    return globalThis[name];
  }
  function work(x, y) {
    var m = _glob("Math");
    return m.max(_calc(0, x, y), _calc(1, x, 2));
  }
  console.log(work(5, 8));
})();
