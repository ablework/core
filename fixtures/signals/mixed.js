// Mixed technology fixture: bundler marker, framework payload, Node.js
// built-in, and a DOM sink. Valid JavaScript; never executed by the tests.

const runtime = __webpack_require__("x");
const bootstrap = JSON.parse(document.getElementById("__NEXT_DATA__").textContent);
const childProcess = require("child_process");

childProcess.exec("echo fixture");
document.getElementById("output").innerHTML = bootstrap.props.page;
