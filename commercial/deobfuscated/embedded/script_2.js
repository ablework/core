self.onmessage = async () => {
    const nav = navigator;
    const str = "WEBGL";
    const t = "UNMASKED";
    const s = "VENDOR";
    const o = "RENDERER";
    const r = "getParameter";
    try {
        const a = new Array(10);
        a[0] = 1;
        a[1] = true;
        a[2] = nav.userAgent;
        a[3] = nav.platform;
        a[4] = nav.deviceMemory || undefined;
        a[5] = nav.hardwareConcurrency || undefined;
        a[6] = nav.language || nav.userLanguage || nav.browserLanguage || nav.systemLanguage;
        a[7] = nav.languages || [];
        try {
            const ctx = new OffscreenCanvas(256, 256).getContext(str.toLowerCase());
            if (ctx) if (-1 !== nav.userAgent.indexOf("Firefox")) {
                const e = ctx[r](ctx[o]);
                const n = ctx[r](ctx[s]);
                a[8] = n;
                a[9] = e;
            } else {
                const e = ctx.getExtension(str + "_debug_renderer_info");
                if (e) {
                    a[8] = ctx[r](e[t + "_" + s + "_" + str]);
                    a[9] = ctx[r](e[t + "_" + o + "_" + str]);
                }
            }
        } catch {}
        postMessage(a);
        (function(e, n, t) {
            const s = "getHighEntropyValues";
            try {
                if (!e) return void t(null);
                if (s in e) {
                    e[s]([
                        "architecture",
                        "bitness",
                        "model",
                        "platformVersion",
                        "wow64",
                        "uaFullVersion"
                    ]).then(function(e) {
                        t(e);
                    }, function() {
                        t(undefined);
                    });
                } else {
                    t(null);
                }
            } catch {
                t(undefined);
            }
        })(nav.userAgentData, 0, function(e) {
            const n = new Array(3);
            n[0] = 3;
            n[1] = false;
            n[2] = e;
            postMessage(n);
        });
    } catch (err) {
        const n = new Array(3);
        n[0] = 5;
        n[1] = false;
        n[2] = err;
        postMessage(n);
    }
};
