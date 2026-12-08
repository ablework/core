function runRegVm(input) {
  var code = [0, 0, input, 0, 1, 7, 1, 2, 0, 1, 2, 3, 2, 1, 5, 3];
  var regs = [];
  var ip = 0;
  while (ip < code.length) {
    switch (code[ip++]) {
      case 0: { var d = code[ip++]; regs[d] = code[ip++]; break; }
      case 1: { var d = code[ip++], a = code[ip++], b = code[ip++]; regs[d] = regs[a] + regs[b]; break; }
      case 2: { var d = code[ip++], a = code[ip++], b = code[ip++]; regs[d] = regs[a] * regs[b]; break; }
      case 3: { var d = code[ip++], s = code[ip++]; regs[d] = regs[s]; break; }
      case 4: { var t = code[ip++]; ip = t; break; }
      case 5: { var s = code[ip++]; return regs[s]; }
      case 6: { var d = code[ip++], a = code[ip++], b = code[ip++]; regs[d] = regs[a] - regs[b]; break; }
      case 7: { var s = code[ip++], t = code[ip++]; if (!regs[s]) ip = t; break; }
      default: break;
    }
  }
  return 0;
}
console.log(runRegVm(5));
