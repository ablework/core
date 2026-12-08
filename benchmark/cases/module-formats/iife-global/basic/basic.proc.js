(function(global) {
  global.MyLib = { val: 6 * 2 };
  console.log("iife:" + global.MyLib.val);
})(typeof window !== "undefined" ? window : globalThis);
