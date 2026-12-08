// String-array folding must be refused when the array escapes through a
// mutating method such as push(). The analyzer records a string-array issue
// and keeps the reads instead of folding them with incomplete values.
var words = ["alpha", "beta", "gamma"];
words.push("delta");

console.log(words[0], words[3], words.length);
