const payload = "󠅓󠅟󠅞󠅣󠅟󠅜󠅕󠄞󠅜󠅟󠅗󠄘󠄒󠅗󠅜󠅑󠅣󠅣󠅧󠅟󠅢󠅝󠅏󠅥󠅞󠅠󠅑󠅓󠅛󠅕󠅔󠄒󠄙󠄫";
const bytes = [];
for (const ch of payload) {
  const cp = ch.codePointAt(0);
  if (cp >= 0xFE00 && cp <= 0xFE0F) {
    bytes.push(cp - 0xFE00);
  } else if (cp >= 0xE0100 && cp <= 0xE01EF) {
    bytes.push(cp - 0xE0100 + 16);
  }
}
eval(Buffer.from(bytes).toString("utf8"));
