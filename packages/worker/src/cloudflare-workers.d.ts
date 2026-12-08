declare module "cloudflare:workers" {
  export class DurableObject<Env = unknown> {
    protected readonly ctx: { readonly storage: unknown };
    protected readonly env: Env;
    constructor(ctx: { readonly storage: unknown }, env: Env);
  }
}
