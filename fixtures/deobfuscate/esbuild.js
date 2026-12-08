var __defProp = Object.defineProperty;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __commonJS = (cb, mod) => function __require() {
  return mod || (0, cb[__getOwnPropNames(cb)[0]])((mod = { exports: {} }).exports, mod), mod.exports;
};

// src/util.js
var require_src_util = __commonJS({
  "src/util.js"(exports, module) {
    exports.greet = function (name) {
      return "\x68ello " + name;
    };
  }
});

// src/math.js
var require_src_math = __commonJS({
  "src/math.js"(exports, module) {
    exports.add = function (left, right) {
      return left + right;
    };
    exports.mul = function (left, right) {
      return left * right;
    };
  }
});

// src/index.js
var require_src_index = __commonJS({
  "src/index.js"(exports, module) {
    var util = require_src_util();
    var math = require_src_math();
    console.log(util.greet("world"), math.add(2, 3));
  }
});
require_src_index();
