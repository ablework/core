var yp, yK, bk, A2;
function init() {
  yp = 0;
  yK = 1;
  bk = "addEventListener";
  A2 = "OffscreenCanvas";
}
init();
const target = {
  addEventListener(ev, fn) {
    console.log(ev, fn());
  },
};
target[bk]("deviceorientation", function () {
  return [A2, yK][yp];
});
