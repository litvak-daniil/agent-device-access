// The issuer Edge Function on the Supabase Edge Runtime (Deno 2.1): the router of handlers.ts with the real deps of
// deps.ts. Deploy: supabase functions deploy issuer (supabase/README.md). This is the only file that uses Deno APIs.
import { handle } from "./handlers.ts";
import { realDeps } from "./deps.ts";
import { ENV_NAMES } from "./lib.ts";

Deno.serve((request: Request) => {
  const env = Object.fromEntries(ENV_NAMES.map((name) => [name, Deno.env.get(name)]));
  return handle(request, realDeps(env, fetch, console.log));
});
