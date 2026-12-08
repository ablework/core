(() => {
  var __webpack_modules__ = {
    "./src/index.js": function (module, exports, require) {
      "use strict";
      var util = require("./src/util.js");
      var math = require("./src/math.js");
      console.log(util.greet("world"), math.add(2, 3));
    },
    "./src/util.js": function (module, exports, require) {
      "use strict";
      exports.greet = function (name) {
        return "\x68ello " + name;
      };
    },
    "./src/math.js": function (module, exports, require) {
      "use strict";
      exports.add = function (left, right) { return left + right; };
      exports.mul = function (left, right) { return left * right; };
    }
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
