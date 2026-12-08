"use strict";

function makeCounter(start) {
  let value = start;
  return {
    inc() {
      value += 1;
      return value;
    },
    get() {
      return value;
    },
  };
}

const counter = makeCounter(4);
counter.inc();
counter.inc();

class Point {
  constructor(x, y) {
    this.x = x;
    this.y = y;
  }

  sum() {
    return this.x + this.y;
  }
}

const points = [new Point(1, 2), new Point(3, 4)];
const sums = points
  .map((point) => point.sum())
  .filter((value) => value > 0)
  .reduce((left, right) => left + right, 0);

const config = { retries: 3, label: "job", nested: { enabled: true } };
try {
  if (config.retries < 1) {
    throw new Error("bad");
  }
  console.log(
    JSON.stringify({
      count: counter.get(),
      sums,
      label: config.label,
      enabled: config.nested.enabled,
    }),
  );
} catch (error) {
  console.log("error: " + error.message);
}
