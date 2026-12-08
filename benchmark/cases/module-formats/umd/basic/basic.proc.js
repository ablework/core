(function(root, factory) {
  if (typeof exports === "object" && typeof module !== "undefined") {
    module.exports = factory();
  } else if (typeof define === "function" && define.amd) {
    define([], factory);
  } else {
    root.UmdLib = factory();
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function() {
  return { calc: function(a, b) { return a * b; } };
});
console.log("umd:" + (3 * 7));
