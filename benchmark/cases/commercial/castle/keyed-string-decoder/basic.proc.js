var vP, vF, lI, dL;
function boot() {
  vP = 3;
  vF = 4;
  lI = 7;
  dL = 19;
}
boot();
var _cache = {};
function nv(b64, a, b) {
  var k = b64 + ":" + a + ":" + b;
  if (k in _cache) return _cache[k];
  var raw = atob(b64);
  var out = "";
  var key = (a ^ b) & 255;
  for (var i = 0; i < raw.length; i++) {
    out += String.fromCharCode(raw.charCodeAt(i) ^ key);
  }
  return (_cache[k] = out);
}
console.log(nv("QEFSTUdBS1ZNQUpQRVBNS0o=", vP << vF | lI, dL), nv("U0FGQFZNUkFW", vP << vF | lI, dL));
