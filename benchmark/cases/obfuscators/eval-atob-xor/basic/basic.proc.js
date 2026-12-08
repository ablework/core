eval((function(b, k) {
  var raw = atob(b), out = "";
  for (var i = 0; i < raw.length; i++) {
    out += String.fromCharCode(raw.charCodeAt(i) ^ k.charCodeAt(i % k.length));
  }
  return out;
})("KFglRCRbLhknWCwfaU8kRWZCJUcqVCBSLw1pF2AXYwZyF2AXeQRiHnA=", "K7"));
