(function (e) {
  var t = {};
  function r(id) {
    if (t[id]) return t[id].exports;
    var o = (t[id] = { exports: {} });
    return e[id].call(o.exports, o, o.exports, r), o.exports;
  }
  r.d = function (exports, def) {
    for (var k in def) {
      if (Object.prototype.hasOwnProperty.call(def, k) && !Object.prototype.hasOwnProperty.call(exports, k)) {
        Object.defineProperty(exports, k, { enumerable: true, get: def[k] });
      }
    }
  };
  r.r = function (exports) {
    Object.defineProperty(exports, "__esModule", { value: true });
  };
  return r((r.s = 20));
})({
  10: function (module, exports, require) {
    function hello() {
      return 1;
    }
    function mainFn() {
      return 2;
    }
    require.r(exports);
    require.d(exports, { greet: () => hello, default: () => mainFn });
  },
  20: function (module, exports, require) {
    var mod = require(10);
    console.log(mod.greet(), mod.default());
  },
});
