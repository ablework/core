var guard = (function() {
  var first = true;
  return function(ctx, fn) {
    var r = first ? function() { if (fn) { var res = fn.apply(ctx, arguments); fn = null; return res; } } : function() {};
    first = false;
    return r;
  };
})();
var selfCheck = guard(this, function() {
  return selfCheck.toString().search("(((.+)+)+)+$").toString().constructor(selfCheck).search("(((.+)+)+)+$");
});
selfCheck();
var _tbl = ["ok-commercial", "unused"];
console.log(_tbl[0]);
