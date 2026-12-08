'use strict';
function a0_0x360f() {
    const _0x39d685 = [
        '829GHsNWV',
        'two',
        'push',
        '545880IUqlwI',
        '3288rVrrQo',
        '630849iZHXAs',
        '1750756Vatitx',
        '824mEZxrj',
        'log',
        '967158HzFxXZ',
        'join',
        '66tDGXIr',
        '549QKnPzk',
        '846448SDaMxt',
        '15oBVqSa',
        'one'
    ];
    a0_0x360f = function () {
        return _0x39d685;
    };
    return a0_0x360f();
}
function a0_0xb148(_0x7928b7, _0x166a5d) {
    _0x7928b7 = _0x7928b7 - 0xeb;
    const _0x360fcc = a0_0x360f();
    let _0xb148b3 = _0x360fcc[_0x7928b7];
    return _0xb148b3;
}
const a0_0x580a13 = a0_0xb148;
(function (_0x17a506, _0xab7945) {
    const _0x4e05f6 = a0_0xb148, _0x1e7151 = _0x17a506();
    while (!![]) {
        try {
            const _0x5804e7 = -parseInt(_0x4e05f6(0xf4)) / 0x1 * (parseInt(_0x4e05f6(0xeb)) / 0x2) + parseInt(_0x4e05f6(0xf9)) / 0x3 + -parseInt(_0x4e05f6(0xf1)) / 0x4 + -parseInt(_0x4e05f6(0xf2)) / 0x5 * (-parseInt(_0x4e05f6(0xed)) / 0x6) + -parseInt(_0x4e05f6(0xfa)) / 0x7 + -parseInt(_0x4e05f6(0xf8)) / 0x8 * (-parseInt(_0x4e05f6(0xf0)) / 0x9) + parseInt(_0x4e05f6(0xf7)) / 0xa * (parseInt(_0x4e05f6(0xef)) / 0xb);
            if (_0x5804e7 === _0xab7945)
                break;
            else
                _0x1e7151['push'](_0x1e7151['shift']());
        } catch (_0x216927) {
            _0x1e7151['push'](_0x1e7151['shift']());
        }
    }
}(a0_0x360f, 0x3b5f9));
function classify(_0x1df5f7) {
    const _0x1d38f2 = a0_0xb148;
    switch (_0x1df5f7 % 0x4) {
    case 0x0:
        return 'zero';
    case 0x1:
        return _0x1d38f2(0xf3);
    case 0x2:
        return _0x1d38f2(0xf5);
    default:
        return 'three';
    }
}
let total = 0x0;
for (let i = 0x0; i < 0xc; i += 0x1) {
    if (i % 0x3 === 0x0)
        total += i;
    else
        i % 0x3 === 0x1 ? total -= 0x1 : total *= 0x2;
}
const values = [];
for (let i = 0x0; i < 0x6; i += 0x1) {
    values[a0_0x580a13(0xf6)](classify(i));
}
console[a0_0x580a13(0xec)](values[a0_0x580a13(0xee)](',')), console[a0_0x580a13(0xec)](total), console[a0_0x580a13(0xec)](total > 0xa ? 'big' : 'small');