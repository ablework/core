// Webpack-style runtime with a static module and one async chunk.
//
// The static module is in the table and can be split. The chunk id map lives
// in the runtime and is not represented in the recovered tree, and the entry
// module still references __webpack_require__.e after recovery. That makes
// this fixture the documented unresolved-chunk gap.
(function () {
  var __webpack_modules__ = {
    "./src/index.js": function (module, exports, require) {
      "use strict";
      var stat = require("./src/static.js");
      __webpack_require__.e(7).then(function (chunk) {
        console.log(stat.label, chunk);
      });
    },
    "./src/static.js": function (module, exports) {
      "use strict";
      exports.label = "static";
    },
  };
  var __webpack_module_cache__ = {};
  function __webpack_require__(moduleId) {
    var cached = __webpack_module_cache__[moduleId];
    if (cached !== undefined) {
      return cached.exports;
    }
    var module = (__webpack_module_cache__[moduleId] = { exports: {} });
    __webpack_modules__[moduleId](module, module.exports, __webpack_require__);
    return module.exports;
  }
  var __webpack_chunk_ids__ = { 7: "./src/chunk-7.js" };
  __webpack_require__.e = function (chunkId) {
    var path = __webpack_chunk_ids__[chunkId];
    return Promise.resolve(path);
  };
  __webpack_require__("./src/index.js");
})();
