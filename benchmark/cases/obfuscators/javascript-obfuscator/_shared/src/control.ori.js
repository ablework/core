"use strict";

function classify(n) {
  switch (n % 4) {
    case 0:
      return "zero";
    case 1:
      return "one";
    case 2:
      return "two";
    default:
      return "three";
  }
}

let total = 0;
for (let i = 0; i < 12; i += 1) {
  if (i % 3 === 0) {
    total += i;
  } else if (i % 3 === 1) {
    total -= 1;
  } else {
    total *= 2;
  }
}

const values = [];
for (let i = 0; i < 6; i += 1) {
  values.push(classify(i));
}

console.log(values.join(","));
console.log(total);
console.log(total > 10 ? "big" : "small");
