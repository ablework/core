goog.provide("app.Math");
const mathNs = goog.require("app.Math");
mathNs.add = function (a, b) {
  return a + b;
};
console.log("goog:" + mathNs.add(4, 5));
