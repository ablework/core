(function (e) {
  var t = {};
  function n(id) {
    if (t[id]) return t[id].exports;
    var o = (t[id] = { exports: {} });
    return e[id].call(o.exports, o, o.exports, n), o.exports;
  }
  return n((n.s = 20));
})({
  10: function (m) {
    m.exports = function (name) {
      return "hello " + name;
    };
  },
  20: function (m, _e, r) {
    var greet = r(10);
    console.log(greet("world"));
  },
});
