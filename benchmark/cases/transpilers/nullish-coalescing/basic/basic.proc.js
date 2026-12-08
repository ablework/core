function readCfg(cfg, t) {
  var _a;
  const x = (_a = cfg.port) !== null && _a !== void 0 ? _a : 8080;
  const y = null != t.name ? t.name : "anonymous";
  return [x, y];
}
console.log(readCfg({ port: 0 }, { name: null }));
