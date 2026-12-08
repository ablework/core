function mix4(p, q, r, s) {
  const w = p | 0;
  const x = q | 0;
  const y = r | 0;
  const z = s | 0;
  return (w + x + (y ^ z)) | 0;
}
