"use strict";

function isEvenProduct() {
  const m = 8;
  return m % 2 === 0;
}

if (isEvenProduct()) {
  console.log("live");
} else {
  console.log("dead");
}
