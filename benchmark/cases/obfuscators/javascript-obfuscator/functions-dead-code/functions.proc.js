'use strict';
const a0_0xd3d2df = a0_0xa32c;
function a0_0x2f7c() {
    const _0xd3435b = [
        'reduce',
        'nested',
        '40vYTLmK',
        'message',
        'stringify',
        'get',
        'GrFQw',
        'enabled',
        '2187645iEAHMt',
        'nyCkv',
        'map',
        'bad',
        '7242983RMOoLh',
        'label',
        '9356880rOIiMS',
        '3UZssWB',
        '631614friHkO',
        'job',
        'error:\x20',
        '2706732qUBTCJ',
        'retries',
        'log',
        '4340012nmkgHv',
        'inc',
        '1710cnTBgD',
        '18991tpMLIN',
        '1NjTqRY',
        'oqQZY',
        'sum'
    ];
    a0_0x2f7c = function () {
        return _0xd3435b;
    };
    return a0_0x2f7c();
}
(function (_0x2d5423, _0x475c5f) {
    const _0x250a83 = a0_0xa32c, _0x50d848 = _0x2d5423();
    while (!![]) {
        try {
            const _0xc15bc6 = parseInt(_0x250a83(0xee)) / 0x1 * (parseInt(_0x250a83(0xe4)) / 0x2) + -parseInt(_0x250a83(0x100)) / 0x3 * (parseInt(_0x250a83(0xea)) / 0x4) + parseInt(_0x250a83(0xf9)) / 0x5 + -parseInt(_0x250a83(0xec)) / 0x6 * (parseInt(_0x250a83(0xed)) / 0x7) + -parseInt(_0x250a83(0xff)) / 0x8 + parseInt(_0x250a83(0xe7)) / 0x9 + -parseInt(_0x250a83(0xf3)) / 0xa * (-parseInt(_0x250a83(0xfd)) / 0xb);
            if (_0xc15bc6 === _0x475c5f)
                break;
            else
                _0x50d848['push'](_0x50d848['shift']());
        } catch (_0xbd48ba) {
            _0x50d848['push'](_0x50d848['shift']());
        }
    }
}(a0_0x2f7c, 0xa126e));
function makeCounter(_0x23d86c) {
    let _0xfd2c74 = _0x23d86c;
    return {
        'inc'() {
            const _0x20eb80 = a0_0xa32c;
            if (_0x20eb80(0xef) !== _0x20eb80(0xef)) {
                if (_0x2fb80b[_0x20eb80(0xe8)] < 0x1)
                    throw new _0x5eb5dd(_0x20eb80(0xfc));
                _0x28a192[_0x20eb80(0xe9)](_0x514f8f[_0x20eb80(0xf5)]({
                    'count': _0x4d7aad[_0x20eb80(0xf6)](),
                    'sums': _0x59cc72,
                    'label': _0x4f07b3[_0x20eb80(0xfe)],
                    'enabled': _0x2b2b98[_0x20eb80(0xf2)][_0x20eb80(0xf8)]
                }));
            } else
                return _0xfd2c74 += 0x1, _0xfd2c74;
        },
        'get'() {
            const _0x261a24 = a0_0xa32c;
            return _0x261a24(0xfa) !== _0x261a24(0xf7) ? _0xfd2c74 : this['x'] + this['y'];
        }
    };
}
const counter = makeCounter(0x4);
function a0_0xa32c(_0x105a49, _0x3369c8) {
    _0x105a49 = _0x105a49 - 0xe4;
    const _0x2f7c20 = a0_0x2f7c();
    let _0xa32c22 = _0x2f7c20[_0x105a49];
    return _0xa32c22;
}
counter['inc'](), counter[a0_0xd3d2df(0xeb)]();
class Point {
    constructor(_0x808eef, _0x208d5f) {
        this['x'] = _0x808eef, this['y'] = _0x208d5f;
    }
    [a0_0xd3d2df(0xf0)]() {
        return this['x'] + this['y'];
    }
}
const points = [
        new Point(0x1, 0x2),
        new Point(0x3, 0x4)
    ], sums = points[a0_0xd3d2df(0xfb)](_0x4551e6 => _0x4551e6[a0_0xd3d2df(0xf0)]())['filter'](_0x3cf0ac => _0x3cf0ac > 0x0)[a0_0xd3d2df(0xf1)]((_0x4c16fb, _0x46edef) => _0x4c16fb + _0x46edef, 0x0), config = {
        'retries': 0x3,
        'label': a0_0xd3d2df(0xe5),
        'nested': { 'enabled': !![] }
    };
try {
    if (config[a0_0xd3d2df(0xe8)] < 0x1)
        throw new Error(a0_0xd3d2df(0xfc));
    console['log'](JSON[a0_0xd3d2df(0xf5)]({
        'count': counter[a0_0xd3d2df(0xf6)](),
        'sums': sums,
        'label': config['label'],
        'enabled': config[a0_0xd3d2df(0xf2)][a0_0xd3d2df(0xf8)]
    }));
} catch (a0_0xd8fd1d) {
    console[a0_0xd3d2df(0xe9)](a0_0xd3d2df(0xe6) + a0_0xd8fd1d[a0_0xd3d2df(0xf4)]);
}