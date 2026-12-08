function combine(base, items) {
  const obj = Object.assign({}, base, { a: 1 });
  const arr = [].concat(items, [1, 2]);
  return [obj, arr];
}
function greet(a) {
  var x = arguments.length > 0 && arguments[0] !== undefined ? arguments[0] : "hi";
  for (var _len = arguments.length, rest = new Array(_len > 1 ? _len - 1 : 0), _key = 1; _key < _len; _key++) {
    rest[_key - 1] = arguments[_key];
  }
  return "hello ".concat(x, "!") + rest.length;
}
console.log(JSON.stringify(combine({ a: 0 }, ["x", "y"])), greet("ada", 9, 8));
