(globalThis.TURBOPACK = globalThis.TURBOPACK || []).push(["chunk-0", {
  "[project]/src/idx.js": (ctx) => { const u = ctx.r("[project]/src/u.js"); console.log(u); },
  "[project]/src/u.js": (ctx) => { ctx.s(["hi", () => 1]); }
}]);
