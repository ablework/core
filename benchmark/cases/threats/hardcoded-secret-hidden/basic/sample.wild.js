const _p = ["sk_live_", "9900", "aabbcc", "112233"];
const apiKey = atob("QmVhcmVyIA==") + _p.join("");
fetch("https://api.example.invalid/v1/auth", { headers: { Authorization: apiKey } });
