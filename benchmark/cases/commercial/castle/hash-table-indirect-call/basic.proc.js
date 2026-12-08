var yp, yK, yA, y0, bf, sU, bx, bc, yb, pP, bw, sG;
function initConsts() {
  yp = 0;
  yK = 1;
  yA = 2;
  y0 = 3;
  bf = 4;
  sU = 5;
  bx = 6;
  bc = 7;
  yb = 15;
  pP = 31;
  bw = "call";
  sG = 3;
}
initConsts();
function invokeSlot(recv, arg, seed, mul) {
  var n_0 = ["push", "push", "round", "push"];
  var n_1 = ((seed ^ yA) + mul * 53837) >>> yp;
  var n_4 = (n_1 ^ n_1 >>> bx) >>> yp;
  var n_6 = (n_4 >>> bf ^ bf) & y0;
  var n_7 = n_6 & yb ^ n_4 >>> yA & yb ^ yA;
  var n_11 = (n_6 >>> sU ^ n_4 >>> bc) & sG;
  var n_12 = (n_11 | -n_11) >>> pP ^ yK;
  var n_13 = (n_7 ^ (yK - n_12) * (n_7 ^ yA)) & y0;
  var n_14 = n_0[n_13];
  var n_16 = recv[n_14];
  return (function () {})[bw][bw](n_16, recv, arg);
}
console.log(invokeSlot(Math, 3.7, 867967483, 1), invokeSlot([1, 2], 3, 8, 0));
