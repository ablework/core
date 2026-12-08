function build(x, y) {
  const a = [x + 1];
  const b = [y * 2];
  return [a, b];
}
console.log(JSON.stringify(build(4, 5)));
