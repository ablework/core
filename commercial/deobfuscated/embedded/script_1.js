self.onconnect = async (t) => {
    const n = t.ports[0];
    n.onmessage = async (t) => {
        try {
            if (t.data === "start") {
                const t = new Array(13);
                t[0] = 2;
                t[1] = false;
                t[2] = navigator.userAgent;
                const userAgentData = navigator.userAgentData;
                if (userAgentData) {
                    if (userAgentData.brands) {
                        t[3] = JSON.stringify(userAgentData.brands);
                    } else {
                        t[3] = "NA";
                    }
                    t[4] = userAgentData.mobile;
                    t[5] = userAgentData.platform;
                    (function(t, n, s) {
                        try {
                            if (!t) return void s(null);
                            if ("getHighEntropyValues" in t) {
                                t.getHighEntropyValues([
                                    "architecture",
                                    "bitness",
                                    "model",
                                    "platformVersion",
                                    "uaFullVersion",
                                    "fullVersionList"
                                ]).then(function(t) {
                                    s(t);
                                }, function() {
                                    s(undefined);
                                });
                            } else {
                                s(null);
                            }
                        } catch {
                            s(undefined);
                        }
                    })(userAgentData, 0, function(s) {
                        if (s) {
                            t[6] = s.architecture || "NA";
                            t[7] = s.bitness || "NA";
                            t[8] = s.model || "NA";
                            t[9] = s.platformVersion || "NA";
                            t[10] = s.uaFullVersion || "NA";
                            if (s.fullVersionList) {
                                t[11] = JSON.stringify(s.fullVersionList);
                            } else {
                                t[11] = "NA";
                            }
                        } else {
                            t[6] = t[7] = t[8] = t[9] = t[10] = t[11] = s === null ? "NA" : "ERR";
                        }
                        n.postMessage(t);
                    });
                } else {
                    t[12] = "NA";
                    n.postMessage(t);
                }
            }
        } catch (err) {
            const s = new Array(3);
            s[0] = 3;
            s[1] = false;
            s[2] = err;
            n.postMessage(s);
        }
    };
    n.start();
};
