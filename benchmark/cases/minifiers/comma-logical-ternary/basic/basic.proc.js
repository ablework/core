function run(e, t) {
  var n = (e = e + 1, e * 2);
  return t && console.log("flag"), n + 3;
}
console.log(run(4, !0), run(2, !1));
