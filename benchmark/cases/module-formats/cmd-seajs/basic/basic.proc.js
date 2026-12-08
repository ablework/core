var __cmd = {};
function seaDefine(id, factory) { var m = { exports: {} }; factory(function(k) { return __cmd[k]; }, m.exports, m); __cmd[id] = m.exports; }
seaDefine("math", function(require, exports, module) { exports.v = 88; });
seaDefine("app", function(require) { console.log("cmd:" + require("math").v); });
