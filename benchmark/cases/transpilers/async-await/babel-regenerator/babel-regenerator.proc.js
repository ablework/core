function _asyncToGenerator(fn) { return function () { return Promise.resolve(fn.apply(this, arguments)); }; }
const load = (function () {
  var _ref = _asyncToGenerator(regeneratorRuntime.mark(function _callee(id) {
    var res;
    return regeneratorRuntime.wrap(function _callee$(_context) {
      while (1) switch (_context.prev = _context.next) {
        case 0:
          _context.next = 2;
          return api.get(id);
        case 2:
          res = _context.sent;
          return _context.abrupt("return", res);
        case 4:
        case "end":
          return _context.stop();
      }
    }, _callee);
  }));
  return function (_x) { return _ref.apply(this, arguments); };
})();
console.log(load(1));
