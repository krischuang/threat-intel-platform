import express from "express";
import { createSchema, createYoga } from "graphql-yoga";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { buildContext } from "./graphql/context.js";
import { resolvers } from "./graphql/resolvers.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const typeDefs = readFileSync(join(__dirname, "graphql", "schema.graphql"), "utf8");

const schema = createSchema({ typeDefs, resolvers });

const yoga = createYoga({
  schema,
  context: buildContext,
  graphqlEndpoint: "/graphql",
});

const app = express();
app.use("/graphql", yoga);
app.get("/healthz", (_req, res) => res.json({ status: "ok" }));

const port = Number(process.env.PORT ?? 8000);
app.listen(port, () => {
  console.log(`threat-intel-platform listening on :${port}`);
});
