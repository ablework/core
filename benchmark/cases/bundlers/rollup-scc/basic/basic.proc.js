function createCommonjsModule(fn) { var m = { exports: {} }; return fn(m, m.exports), m.exports; }
var modA = createCommonjsModule(function(m) { m.exports = { v: 1 }; });
var modB = createCommonjsModule(function(m) { console.log(modA.v); });
