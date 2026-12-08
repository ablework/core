const add = a => b => k => k(a + b);
const mul = a => b => k => k(a * b);
function f(x) {
  return add(x)(1)(t1 => mul(t1)(2)(t2 => t2 + 3));
}
