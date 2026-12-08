function safeAssign(dst, src) {
  for (const k of Object.keys(src)) {
    if (k === "__proto__" || k === "constructor" || k === "prototype") continue;
    dst[k] = src[k];
  }
  return dst;
}
function testPollute(keyName, val) {
  const target = {};
  const payload = Object.defineProperty({}, keyName, { value: val, enumerable: true });
  safeAssign(target, payload);
  return ({}).polluted === undefined && target.safeKey === 7;
}
