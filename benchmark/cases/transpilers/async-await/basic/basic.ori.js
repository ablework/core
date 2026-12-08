async function loadValue(flag) {
  const base = await Promise.resolve(21);
  return flag ? base * 2 : base;
}
loadValue(true).then((v) => console.log("async=" + v));
