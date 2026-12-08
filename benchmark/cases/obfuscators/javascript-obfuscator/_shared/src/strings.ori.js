"use strict";

function banner(name) {
  const upper = name.toUpperCase();
  const parts = ["alpha", "beta", "gamma"];
  return `Hello, ${upper}! ` + parts.join("-");
}

const codes = [72, 101, 108, 108, 111]
  .map((n) => String.fromCharCode(n))
  .join("");
const encoded = encodeURIComponent("a b&c=d");
const rot13 = "uryyb".replace(/[a-z]/g, (ch) =>
  String.fromCharCode((((ch.charCodeAt(0) - 97 + 13) % 26) + 97)),
);

console.log(banner("world"));
console.log(codes);
console.log(decodeURIComponent(encoded));
console.log("rot13: " + rot13);
