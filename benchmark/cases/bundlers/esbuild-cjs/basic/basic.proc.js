var __getOwnPropNames = Object.getOwnPropertyNames;
var __commonJS = (cb, mod) => function __require() {
  return mod || (0, cb[__getOwnPropNames(cb)[0]])((mod = { exports: {} }).exports, mod), mod.exports;
};
var __esm = (fn, res) => function __init() {
  return fn && (res = (0, fn[__getOwnPropNames(fn)[0]])(fn = 0)), res;
};
var require_a = __commonJS({
  "src/a.js"(exports, module) {
    exports.v = 11;
  }
});
var init_index = __esm({
  "src/index.js"() {
    console.log(require_a().v);
  }
});
init_index();
