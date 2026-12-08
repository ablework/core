function readCfg(cfg, t) {
  const x = cfg.port ?? 8080;
  const y = t.name ?? "anonymous";
  return [x, y];
}
console.log(readCfg({ port: 0 }, { name: null }));
