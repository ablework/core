function runVm(input) {
  var code = [0, input, 0, 10, 1, 0, 3, 2, 7];
  var stack = [];
  var ip = 0;
  while (ip < code.length) {
    switch (code[ip++]) {
      case 0: stack.push(code[ip++]); break;
      case 1: { var b = stack.pop(), a = stack.pop(); stack.push(a + b); break; }
      case 2: { var b = stack.pop(), a = stack.pop(); stack.push(a * b); break; }
      case 3: { var b = stack.pop(), a = stack.pop(); stack.push(a - b); break; }
      case 4: { var t = code[ip++]; ip = t; break; }
      case 5: { var t = code[ip++]; if (!stack.pop()) ip = t; break; }
      case 6: { stack.pop(); break; }
      case 7: return stack.pop();
      case 8: { var v = stack[stack.length - 1]; stack.push(v); break; }
      default: break;
    }
  }
  return 0;
}
console.log(runVm(4));
