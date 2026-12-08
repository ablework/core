function _inherits(sub, sup) { sub.prototype = Object.create(sup.prototype); }
function _classCallCheck(a, b) {}
function _createClass(c, p) {}
var Animal = (function (_Base) {
  _inherits(Animal, _Base);
  function Animal(name) {
    var _this;
    _classCallCheck(this, Animal);
    _this = _super.call(this, name);
    _this.name = name;
    return _this;
  }
  _createClass(Animal, [{
    key: "speak",
    value: function speak() { return this.name; }
  }], [{
    key: "kind",
    value: function kind() { return "animal"; }
  }]);
  return Animal;
})(Base);
