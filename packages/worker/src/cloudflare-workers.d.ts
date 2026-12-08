declare module "cloudflare:workers" {
  export class DurableObject<Env = unknown> {
    protected readonly ctx: { readonly storage: unknown };
    protected readonly env: Env;
    constructor(ctx: { readonly storage: unknown }, env: Env);
  }

  export const env: Record<string, unknown>;
  export const exports: {
    readonly default: {
      fetch(request: Request): Promise<Response>;
    };
  };
}
