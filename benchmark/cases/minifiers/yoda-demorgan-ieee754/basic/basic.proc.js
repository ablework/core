function check(a, b, s) {
  var c = Object.is(0 === a ? (a === 0 ? (1 / a < 0 ? -0 : 0) : a) : a, -0) ? "-0" : "+0";
  var lt = !(a < b);
  var eq = "ok" === s && !0;
  return [c, lt, eq];
}
