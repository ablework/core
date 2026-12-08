// Plain CommonJS file: no module table, one export built from a string
// expression. The recovered tree has a stub index.js because there is no
// entry module to detect, so this fixture only verifies that the recovered
// tree loads without error.
var greeting = "hello" + " " + "single";

function describe(name) {
  return greeting + ", " + name;
}

module.exports = {
  greeting: greeting,
  describe: describe,
};
