"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.loadProfile = void 0;
var _api = _interopRequireDefault(require("./api"));
function _interopRequireDefault(e) { return e && e.__esModule ? e : { default: e }; }
var loadProfile = async function(e) { return _api.default.fetchUser(e); };
exports.loadProfile = loadProfile;
