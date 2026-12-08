const tbl = { a: 10, b: 32 };
with (tbl) {
  console.log(a + b);
}
