import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { webcrypto } from "node:crypto";
import { runInNewContext } from "node:vm";
import test from "node:test";

const html = readFileSync(new URL("../assets/demo/route-recovery.html", import.meta.url), "utf8");
const captures = JSON.parse(html.match(/id="captures">([^<]+)<\/script>/)[1]);
const source = html.match(/<script id="verifier">([\s\S]*?)<\/script>/)[1];
const verify = runInNewContext(source + "\nverifyReplay", { crypto: webcrypto, atob, TextEncoder });

for (const recovered of ["A", "B"]) {
  test("only route " + recovered + " recovers", async () => {
    const rows = await verify([captures.initial, captures[recovered]]);
    assert.equal(rows[0].a, "FAILED");
    assert.equal(rows[0].b, "FAILED");
    assert.equal(rows[1].a, recovered === "A" ? "COMPLETE" : "FAILED");
    assert.equal(rows[1].b, recovered === "B" ? "COMPLETE" : "FAILED");
    assert.equal(rows[1].aggregate.statement.state, "firing");
  });
}

const corruptions = {
  "changed signed target": c => { c.samples[0].statement.endpoint_alias = "B"; },
  "changed signed generation": c => { c.samples[0].statement.inventory_generation = "2"; },
  "replaced source bytes": c => { c.facts[0] += " "; },
  "missing sibling": c => { c.samples.pop(); },
  "duplicated sibling": c => { c.samples[0] = c.samples[1]; c.facts[0] = c.facts[1]; },
  "sample from other branch": c => { c.samples[0] = captures.A.samples[0]; c.facts[0] = captures.A.facts[0]; },
  "wrong aggregate signature": c => { const e = JSON.parse(c.aggregate); e.signatures.Ed25519 = captures.B.samples[0].signature; c.aggregate = JSON.stringify(e); },
};
for (const [description, corrupt] of Object.entries(corruptions)) {
  test("refuses " + description, async () => {
    const changed = structuredClone(captures.B);
    corrupt(changed);
    await assert.rejects(verify([captures.initial, changed]));
  });
}
test("refuses replayed or reversed checkpoints", async () => {
  await assert.rejects(verify([captures.initial, captures.initial]));
  await assert.rejects(verify([captures.B, captures.initial]));
});
