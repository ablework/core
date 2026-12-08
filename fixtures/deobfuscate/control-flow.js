// Control-flow flattening in the style of obfuscator.io.
//
// The states are visited in the literal order "0|2|1", so the function always
// logs the same value. The dispatcher is local and its order is a literal; a
// sound unflattener may rewrite this function, but no state may be guessed.
function classify(score) {
  var accumulator = 0;
  var label = "";
  var order = "0|2|1".split("|");
  var i = 0;
  while (i < order.length) {
    switch (order[i++]) {
      case "0":
        accumulator = score * 2;
        label = "start";
        break;
      case "1":
        accumulator += 1;
        label = label + ":done";
        break;
      case "2":
        accumulator += 5;
        label = label + ":middle";
        break;
    }
  }
  return label + ":" + accumulator;
}

console.log(classify(3));
