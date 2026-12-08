'use strict';
const a0_0x3597a9 = a0_0xb148;
function a0_0x360f() {
    const _0x41afe4 = [
        '6VsJyUC',
        '11fUahuO',
        'two',
        '3PzkIUq',
        '252015XIrafq',
        '1761730NxvDXq',
        'three',
        '111248bYVCbb',
        '644833LLYTFN',
        '42644rQoQKn',
        '100628itxrVr',
        '9YaXqeU',
        '270744NkUfyI',
        'zero',
        'small',
        'push',
        'log',
        '4lwItDG'
    ];
    a0_0x360f = function () {
        return _0x41afe4;
    };
    return a0_0x360f();
}
(function (_0x331f9a, _0x41fb33) {
    const _0x130203 = a0_0xb148, _0x18cad3 = _0x331f9a();
    while (!![]) {
        try {
            const _0xaacee9 = parseInt(_0x130203(0xf2)) / 0x1 + -parseInt(_0x130203(0xf1)) / 0x2 * (parseInt(_0x130203(0xeb)) / 0x3) + -parseInt(_0x130203(0xf9)) / 0x4 * (parseInt(_0x130203(0xec)) / 0x5) + -parseInt(_0x130203(0xfa)) / 0x6 * (parseInt(_0x130203(0xf0)) / 0x7) + parseInt(_0x130203(0xef)) / 0x8 * (parseInt(_0x130203(0xf3)) / 0x9) + -parseInt(_0x130203(0xed)) / 0xa * (-parseInt(_0x130203(0xfb)) / 0xb) + -parseInt(_0x130203(0xf4)) / 0xc;
            if (_0xaacee9 === _0x41fb33)
                break;
            else
                _0x18cad3['push'](_0x18cad3['shift']());
        } catch (_0x2e34fb) {
            _0x18cad3['push'](_0x18cad3['shift']());
        }
    }
}(a0_0x360f, 0x1976d));
function classify(_0x35fa8e) {
    const _0x11b204 = a0_0xb148;
    switch (_0x35fa8e % 0x4) {
    case 0x0:
        return _0x11b204(0xf5);
    case 0x1:
        return 'one';
    case 0x2:
        return _0x11b204(0xfc);
    default:
        return _0x11b204(0xee);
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
    values[a0_0x3597a9(0xf7)](classify(i));
}
function a0_0xb148(_0x7928b7, _0x166a5d) {
    _0x7928b7 = _0x7928b7 - 0xeb;
    const _0x360fcc = a0_0x360f();
    let _0xb148b3 = _0x360fcc[_0x7928b7];
    return _0xb148b3;
}
console[a0_0x3597a9(0xf8)](values['join'](',')), console[a0_0x3597a9(0xf8)](total), console['log'](total > 0xa ? 'big' : a0_0x3597a9(0xf6));