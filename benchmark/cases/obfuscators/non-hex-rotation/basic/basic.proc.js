function tableFn() {
  var items = ["alpha", "beta", "gamma", "delta", "epsilon"];
  tableFn = function() { return items; };
  return tableFn();
}
function pick(i) {
  return tableFn()[i];
}
(function(fn, target) {
  var list = fn();
  while (true) {
    if (list[0] === target) break;
    list.push(list.shift());
  }
})(tableFn, "gamma");
console.log(pick(0) + "-" + pick(2));
