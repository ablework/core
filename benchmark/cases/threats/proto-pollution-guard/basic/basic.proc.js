const _k = ["__" + "proto__", "con" + "structor", "proto" + "type"];
function safeAssign(dst, src) {
  for (const k of Object.keys(src)) {
    if (k === _k[0] || k === _k[1] || k === _k[2]) continue;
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
