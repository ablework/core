function decodeBytes(arr, key) {
  var buf = new Uint8Array(arr.length);
  for (var i = 0; i < arr.length; i++) buf[i] = arr[i] ^ key;
  return new TextDecoder("utf-8").decode(buf);
}
console.log(decodeBytes([98, 105, 110, 97, 114, 121].map(function(x){return x ^ 23;}), 23));
