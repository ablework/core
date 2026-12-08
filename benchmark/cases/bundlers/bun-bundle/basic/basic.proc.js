var __getOwnPropNames = Object.getOwnPropertyNames;
var __commonJS = (cb, mod) => function __require() {
  return mod || (0, cb[__getOwnPropNames(cb)[0]])((mod = { exports: {} }).exports, mod), mod.exports;
};
var __esm = (fn, res) => function __init() {
  return fn && (res = (0, fn[__getOwnPropNames(fn)[0]])(fn = 0)), res;
};
var require_helper = __commonJS({
  "src/helper.js"(exports) {
    exports.n = 5;
  }
});
var init_entry = __esm({
  "src/entry.js"() {
    console.log("bun-mod:" + require_helper().n);
  }
});
init_entry();
