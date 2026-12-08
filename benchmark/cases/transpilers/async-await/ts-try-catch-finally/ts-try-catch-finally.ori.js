function fetchItem(x) { return Promise.resolve(x * 2); }
function logErr(e) { console.log("err:" + e); }
function cleanup() { console.log("cleanup"); }
async function runTask(x) {
  let res;
  try {
    res = await fetchItem(x);
  } catch (e_1) {
    logErr(e_1);
  } finally {
    cleanup();
  }
  return res;
}
runTask(21).then((v) => console.log("res=" + v));
