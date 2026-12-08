"use strict";

const delay = (value, ms) =>
  new Promise((resolve) => setTimeout(() => resolve(value), ms));

async function main() {
  const first = await delay("one", 5);
  const second = await delay("two", 1);
  console.log([first, second].join("+"));
}

main()
  .then(() => console.log("done"))
  .catch((error) => {
    console.log("failed: " + error.message);
    process.exitCode = 1;
  });
