// Browserify-style module table: each entry is [factory, dependency map] and
// the bundle ends with an entry array. Module ids are numeric, and the entry
// module requires module 2 by id so the relationship can be resolved without
// depending on a dependency-map alias.
(function () {
  function load(modules, cache, entries) {
    function localRequire(id) {
      if (cache[id]) {
        return cache[id].exports;
      }
      var module = (cache[id] = { exports: {} });
      modules[id][0].call(module.exports, localRequire, module, module.exports);
      return module.exports;
    }
    return localRequire(entries[0]);
  }
  return load;
})()(
  {
    1: [
      function (require, module, exports) {
        var util = require(2);
        console.log(util.greet("browserify"));
      },
      { "./util": 2 },
    ],
    2: [
      function (require, module, exports) {
        exports.greet = function (name) {
          return "hello " + name;
        };
      },
      {},
    ],
    3: [
      function (require, module, exports) {
        module.exports = "unused";
      },
      {},
    ],
  },
  {},
  [1],
);
