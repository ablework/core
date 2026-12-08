var __mods = {};
function define(id, deps, fn) { __mods[id] = fn.apply(null, deps.map(function(d) { return __mods[d]; })); }
define("dep", [], function() { return { n: 42 }; });
define("main", ["dep"], function(d) { console.log("amd:" + d.n); return d.n; });
