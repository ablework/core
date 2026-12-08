function check(a, b, s) {
  const zeroSign = Object.is(a, -0) ? "-0" : "+0";
  const lt = !(a < b);
  const eq = s === "ok";
  return [zeroSign, lt, eq];
}
