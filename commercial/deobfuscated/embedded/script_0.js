self.onmessage = function() {
    try {
        var e = typeof performance !== "undefined" && typeof performance.now === "function";
        var n = e ? performance.now() : Date.now();
        var r = e ? performance.now() : Date.now();
        var o = new Array(3);
        o[0] = 4;
        o[1] = false;
        o[2] = r - n;
        self.postMessage(o);
    } catch (err) {
        var a = new Array(3);
        a[0] = 5;
        a[1] = false;
        a[2] = err;
        self.postMessage(a);
    }
};
