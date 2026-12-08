'use strict';
const a0_0x52b2c7 = a0_0xa32c;
(function (_0x2baab5, _0xda12ca) {
    const _0x1a5a16 = a0_0xa32c, _0x547d43 = _0x2baab5();
    while (!![]) {
        try {
            const _0x19a69b = -parseInt(_0x1a5a16(0xe4)) / 0x1 + -parseInt(_0x1a5a16(0xf1)) / 0x2 * (-parseInt(_0x1a5a16(0xf5)) / 0x3) + parseInt(_0x1a5a16(0xe9)) / 0x4 + -parseInt(_0x1a5a16(0xed)) / 0x5 + -parseInt(_0x1a5a16(0xf7)) / 0x6 * (-parseInt(_0x1a5a16(0xec)) / 0x7) + parseInt(_0x1a5a16(0xee)) / 0x8 + parseInt(_0x1a5a16(0xf4)) / 0x9 * (parseInt(_0x1a5a16(0xea)) / 0xa);
            if (_0x19a69b === _0xda12ca)
                break;
            else
                _0x547d43['push'](_0x547d43['shift']());
        } catch (_0x299634) {
            _0x547d43['push'](_0x547d43['shift']());
        }
    }
}(a0_0x2f7c, 0x41c51));
function makeCounter(_0x23e62c) {
    let _0x37f7c4 = _0x23e62c;
    return {
        'inc'() {
            return _0x37f7c4 += 0x1, _0x37f7c4;
        },
        'get'() {
            return _0x37f7c4;
        }
    };
}
function a0_0x2f7c() {
    const _0x40c41c = [
        '388148YoFhmn',
        '780kcFXCI',
        'enabled',
        '221795LlAtiT',
        '1448400yCkvGr',
        '1869328qerLcP',
        'job',
        'stringify',
        '26686ARculJ',
        'map',
        'sum',
        '44028MhGGeI',
        '3cOoqQZ',
        'filter',
        '24FQwfBx',
        'nested',
        'message',
        'get',
        'retries',
        '293289WRxZfv',
        'inc',
        'reduce',
        'log',
        'label'
    ];
    a0_0x2f7c = function () {
        return _0x40c41c;
    };
    return a0_0x2f7c();
}
const counter = makeCounter(0x4);
counter[a0_0x52b2c7(0xe5)](), counter[a0_0x52b2c7(0xe5)]();
class Point {
    constructor(_0x20e7e4, _0x283ecd) {
        this['x'] = _0x20e7e4, this['y'] = _0x283ecd;
    }
    [a0_0x52b2c7(0xf3)]() {
        return this['x'] + this['y'];
    }
}
function a0_0xa32c(_0x105a49, _0x3369c8) {
    _0x105a49 = _0x105a49 - 0xe4;
    const _0x2f7c20 = a0_0x2f7c();
    let _0xa32c22 = _0x2f7c20[_0x105a49];
    return _0xa32c22;
}
const points = [
        new Point(0x1, 0x2),
        new Point(0x3, 0x4)
    ], sums = points[a0_0x52b2c7(0xf2)](_0x1a88f4 => _0x1a88f4[a0_0x52b2c7(0xf3)]())[a0_0x52b2c7(0xf6)](_0x51cafe => _0x51cafe > 0x0)[a0_0x52b2c7(0xe6)]((_0x28f998, _0x48cceb) => _0x28f998 + _0x48cceb, 0x0), config = {
        'retries': 0x3,
        'label': a0_0x52b2c7(0xef),
        'nested': { 'enabled': !![] }
    };
try {
    if (config[a0_0x52b2c7(0xfb)] < 0x1)
        throw new Error('bad');
    console[a0_0x52b2c7(0xe7)](JSON[a0_0x52b2c7(0xf0)]({
        'count': counter[a0_0x52b2c7(0xfa)](),
        'sums': sums,
        'label': config[a0_0x52b2c7(0xe8)],
        'enabled': config[a0_0x52b2c7(0xf8)][a0_0x52b2c7(0xeb)]
    }));
} catch (a0_0x2eca11) {
    console[a0_0x52b2c7(0xe7)]('error:\x20' + a0_0x2eca11[a0_0x52b2c7(0xf9)]);
}