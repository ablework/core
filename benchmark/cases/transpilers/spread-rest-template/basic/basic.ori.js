function combine(base, items) {
  const obj = { ...base, a: 1 };
  const arr = [...items, 1, 2];
  return [obj, arr];
}
function greet(x = "hi", ...rest) {
  return `hello ${x}!` + rest.length;
}
console.log(JSON.stringify(combine({ a: 0 }, ["x", "y"])), greet("ada", 9, 8));
