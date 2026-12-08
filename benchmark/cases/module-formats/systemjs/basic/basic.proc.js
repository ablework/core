var System = { register: function(deps, fn) { var out = {}; var r = fn(function(k, v) { out[k] = v; }, {}); r.execute(); } };
System.register([], function(_export) {
  return { setters: [], execute: function() { _export("v", 15); console.log("sys:" + 15); } };
});
