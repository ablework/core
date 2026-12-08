const target = {
  addEventListener(ev, fn) {
    console.log(ev, fn());
  },
};
target.addEventListener("deviceorientation", () => ["OffscreenCanvas", 1][0]);
