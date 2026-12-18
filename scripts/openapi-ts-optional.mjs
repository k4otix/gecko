// Writes a TypeScript file asserting that every optional property of every request
// schema in an OpenAPI document is optional in the types openapi-typescript generates
// from it, as `schema.d.ts` beside the output. `tsc` checks the assertions.
// Usage: node openapi-ts-optional.mjs <openapi.json> <out.ts>
import { readFileSync, writeFileSync } from "node:fs";

const [specPath, outPath] = process.argv.slice(2);
if (!specPath || !outPath) {
  console.error("usage: openapi-ts-optional.mjs <openapi.json> <out.ts>");
  process.exit(2);
}
const doc = JSON.parse(readFileSync(specPath, "utf8"));
const schemas = doc.components?.schemas ?? {};
const prefix = "#/components/schemas/";

const roots = new Set();
for (const item of Object.values(doc.paths ?? {})) {
  for (const op of Object.values(item)) {
    const ref = op?.requestBody?.content?.["application/json"]?.schema?.$ref;
    if (ref?.startsWith(prefix)) roots.add(ref.slice(prefix.length));
  }
}
if (roots.size === 0) {
  console.error(`${specPath}: no request body references a component`);
  process.exit(1);
}

// Every component a request body reaches through `$ref`.
const reached = new Set();
const refs = (node, out) => {
  if (Array.isArray(node)) node.forEach((n) => refs(n, out));
  else if (node && typeof node === "object") {
    if (typeof node.$ref === "string" && node.$ref.startsWith(prefix)) {
      out.push(node.$ref.slice(prefix.length));
    }
    Object.values(node).forEach((n) => refs(n, out));
  }
};
const stack = [...roots];
while (stack.length) {
  const name = stack.pop();
  if (reached.has(name) || !(name in schemas)) continue;
  reached.add(name);
  refs(schemas[name], stack);
}

const lines = [
  'import type { components } from "./schema";',
  "type Optional<S, K extends keyof S> = Record<never, never> extends Pick<S, K> ? true : false;",
];
let count = 0;
for (const name of [...reached].sort()) {
  const schema = schemas[name];
  const required = new Set(schema.required ?? []);
  for (const prop of Object.keys(schema.properties ?? {}).sort()) {
    if (required.has(prop)) continue;
    const id = `${name}_${prop}`.replace(/[^A-Za-z0-9_]/g, "_");
    lines.push(
      `export const ${id}: Optional<components["schemas"]["${name}"], ${JSON.stringify(prop)}> = true;`,
    );
    count += 1;
  }
}
writeFileSync(outPath, lines.join("\n") + "\n");
console.log(count);
