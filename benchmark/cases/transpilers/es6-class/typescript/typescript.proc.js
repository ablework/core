function BaseGreeter(prefix) { this.prefix = prefix; }
function __extends(d, b) { for (var p in b) if (Object.prototype.hasOwnProperty.call(b, p)) d[p] = b[p]; function __() { this.constructor = d; } d.prototype = b === null ? Object.create(b) : (__.prototype = b.prototype, new __()); }
var Greeter = (function (_super) {
  __extends(Greeter, _super);
  function Greeter(prefix, msg) {
    var _this = _super.call(this, prefix) || this;
    _this.msg = msg;
    return _this;
  }
  Greeter.prototype.hi = function () { return this.prefix + ":" + this.msg; };
  return Greeter;
})(BaseGreeter);
console.log(new Greeter("ok", "hi").hi());
