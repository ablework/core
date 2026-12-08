"use strict";

const config = JSON.parse('{"retries":3,"label":"job","nested":{"enabled":true}}');
if (config.retries < 1) {
  throw new Error("bad");
}
console.log(JSON.stringify({ retries: config.retries, label: config.label, enabled: config.nested.enabled }));
