// A small webpack table with a nested module id path and one require that has
// no table entry. The unresolved require lives in a function that is never
// called, so the unresolved edge is still reported without preventing the
// recovered tree from loading.
(function () {
  var __webpack_modules__ = {
    "./src/index.js": function (module, exports, require) {
      "use strict";
      var helper = require("./src/nested/deep/helper.js");

      function loadOptional() {
        return require("./src/nested/deep/missing.js");
      }

      console.log(helper.value, typeof loadOptional);
    },
    "./src/nested/deep/helper.js": function (module, exports) {
      "use strict";
      exports.value = "nested";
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
  __webpack_require__("./src/index.js");
})();
