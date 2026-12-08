'use strict';
const a0_0xd3c8a8 = a0_0xa32c;
(function (_0x3d3721, _0x281d5c) {
    const _0x3bc370 = a0_0xa32c, _0xf7df7e = _0x3d3721();
    while (!![]) {
        try {
            const _0x3724d8 = -parseInt(_0x3bc370(0xf6)) / 0x1 * (parseInt(_0x3bc370(0xe5)) / 0x2) + -parseInt(_0x3bc370(0xed)) / 0x3 + parseInt(_0x3bc370(0xe4)) / 0x4 + parseInt(_0x3bc370(0xeb)) / 0x5 + -parseInt(_0x3bc370(0xef)) / 0x6 * (-parseInt(_0x3bc370(0xf3)) / 0x7) + -parseInt(_0x3bc370(0xee)) / 0x8 + -parseInt(_0x3bc370(0xe9)) / 0x9 * (parseInt(_0x3bc370(0xf8)) / 0xa);
            if (_0x3724d8 === _0x281d5c)
                break;
            else
                _0xf7df7e['push'](_0xf7df7e['shift']());
        } catch (_0x30b4e7) {
            _0xf7df7e['push'](_0xf7df7e['shift']());
        }
    }
}(a0_0x2f7c, 0xc4e40));
function a0_0xa32c(_0x105a49, _0x3369c8) {
    _0x105a49 = _0x105a49 - 0xe4;
    const _0x2f7c20 = a0_0x2f7c();
    let _0xa32c22 = _0x2f7c20[_0x105a49];
    return _0xa32c22;
}
function a0_0x2f7c() {
    const _0x5c4791 = [
        '54066xhUnwj',
        'stringify',
        'sum',
        'enabled',
        '1162KqNjTq',
        'error:\x20',
        'label',
        '6531FQwfBx',
        'inc',
        '1563810WBnmkg',
        'filter',
        '4111916MhGGeI',
        '222LlAtiT',
        'job',
        'reduce',
        'bad',
        '72kOUZss',
        'log',
        '7798030kcFXCI',
        'map',
        '1761753qerLcP',
        '5709656RYfriH'
    ];
    a0_0x2f7c = function () {
        return _0x5c4791;
    };
    return a0_0x2f7c();
}
function makeCounter(_0xad89a1) {
    let _0x27ad7c = _0xad89a1;
    return {
        'inc'() {
            return _0x27ad7c += 0x1, _0x27ad7c;
        },
        'get'() {
            return _0x27ad7c;
        }
    };
}
const counter = makeCounter(0x4);
counter['inc'](), counter[a0_0xd3c8a8(0xf7)]();
class Point {
    constructor(_0x313a56, _0x4f8418) {
        this['x'] = _0x313a56, this['y'] = _0x4f8418;
    }
    [a0_0xd3c8a8(0xf1)]() {
        return this['x'] + this['y'];
    }
}
const points = [
        new Point(0x1, 0x2),
        new Point(0x3, 0x4)
    ], sums = points[a0_0xd3c8a8(0xec)](_0x52b51d => _0x52b51d[a0_0xd3c8a8(0xf1)]())[a0_0xd3c8a8(0xf9)](_0x24ee97 => _0x24ee97 > 0x0)[a0_0xd3c8a8(0xe7)]((_0x1448cc, _0x40927a) => _0x1448cc + _0x40927a, 0x0), config = {
        'retries': 0x3,
        'label': a0_0xd3c8a8(0xe6),
        'nested': { 'enabled': !![] }
    };
try {
    if (config['retries'] < 0x1)
        throw new Error(a0_0xd3c8a8(0xe8));
    console[a0_0xd3c8a8(0xea)](JSON[a0_0xd3c8a8(0xf0)]({
        'count': counter['get'](),
        'sums': sums,
        'label': config[a0_0xd3c8a8(0xf5)],
        'enabled': config['nested'][a0_0xd3c8a8(0xf2)]
    }));
} catch (a0_0x5589f1) {
    console[a0_0xd3c8a8(0xea)](a0_0xd3c8a8(0xf4) + a0_0x5589f1['message']);
}