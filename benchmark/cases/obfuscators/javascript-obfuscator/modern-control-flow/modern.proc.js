'use strict';
const a0_0x271a26 = a0_0x19e3;
(function (_0x16832f, _0x46c032) {
    const _0x1903fb = a0_0x19e3, _0x3db6d8 = _0x16832f();
    while (!![]) {
        try {
            const _0x5d49d7 = parseInt(_0x1903fb(0x1be)) / 0x1 + -parseInt(_0x1903fb(0x1b6)) / 0x2 + parseInt(_0x1903fb(0x1b7)) / 0x3 + -parseInt(_0x1903fb(0x1c4)) / 0x4 + -parseInt(_0x1903fb(0x1bf)) / 0x5 + -parseInt(_0x1903fb(0x1bb)) / 0x6 + parseInt(_0x1903fb(0x1c5)) / 0x7;
            if (_0x5d49d7 === _0x46c032)
                break;
            else
                _0x3db6d8['push'](_0x3db6d8['shift']());
        } catch (_0x409fbe) {
            _0x3db6d8['push'](_0x3db6d8['shift']());
        }
    }
}(a0_0xbaab, 0x7cd8e));
function a0_0x19e3(_0x2fc6d3, _0xa15290) {
    _0x2fc6d3 = _0x2fc6d3 - 0x1b5;
    const _0xbaab49 = a0_0xbaab();
    let _0x19e3de = _0xbaab49[_0x2fc6d3];
    return _0x19e3de;
}
function a0_0xbaab() {
    const _0x125191 = [
        '3137970bqMAcy',
        'join',
        'ada',
        '511117rTubff',
        '3638705wKHCaB',
        'anonymous',
        'admin',
        'dev',
        'user',
        '2174552lTKoDD',
        '10616466YGCRtY',
        'stringify',
        '844012LyRwDP',
        '2099997MdnFZC',
        'count',
        'ops',
        'active'
    ];
    a0_0xbaab = function () {
        return _0x125191;
    };
    return a0_0xbaab();
}
const source = {
        'user': {
            'name': a0_0x271a26(0x1bd),
            'roles': [
                a0_0x271a26(0x1c1),
                a0_0x271a26(0x1c2)
            ]
        },
        'count': 0x0
    }, name = source[a0_0x271a26(0x1c3)]?.['name'] ?? a0_0x271a26(0x1c0), {roles} = source['user'], merged = {
        ...source[a0_0x271a26(0x1c3)],
        'active': !![]
    }, list = [
        ...roles,
        a0_0x271a26(0x1b9)
    ], result = {
        'name': name,
        'count': source[a0_0x271a26(0x1b8)] ?? 0x7,
        'active': merged[a0_0x271a26(0x1ba)],
        'list': list[a0_0x271a26(0x1bc)]('|')
    };
console['log'](JSON[a0_0x271a26(0x1b5)](result));