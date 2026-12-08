var Color;
(function (Color) {
  Color[Color["Red"] = 0] = "Red";
  Color[Color["Green"] = 1] = "Green";
  Color["Custom"] = "custom";
})(Color || (Color = {}));
console.log(Color.Red, Color[1], Color.Custom);
