import { DurableObject } from "cloudflare:workers";

export class PairingDO extends DurableObject {
  constructor(ctx: DurableObjectState, env: any) {
    super(ctx, env);
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;

    if (path === "/request") {
      if (request.method === "GET") return this.getRequest();
      if (request.method === "POST") return this.upsertRequest(request);
    }
    if (path === "/response") {
      if (request.method === "POST") return this.setResponse(request);
    }

    return new Response("Not Found", { status: 404 });
  }

  private async getRequest() {
    const data = await this.ctx.storage.get("request") as any;
    if (!data) return Response.json({ status: "not_found", supportsV2: false });

    if (data.response && data.responseAccountId) {
      return Response.json({
        status: "authorized",
        supportsV2: !!data.supportsV2,
        response: data.response,
        responseAccountId: data.responseAccountId
      });
    }
    return Response.json({ status: "pending", supportsV2: !!data.supportsV2 });
  }

  private async upsertRequest(request: Request) {
    const body = await request.json() as any;
    let data = await this.ctx.storage.get("request") as any;

    if (data) {
      if (data.response && data.responseAccountId) {
        return Response.json({
          state: "authorized",
          response: data.response,
          responseAccountId: data.responseAccountId
        });
      }
    } else {
      data = {
        publicKey: body.publicKey,
        supportsV2: body.supportsV2 ?? false,
        createdAt: Date.now()
      };
      await this.ctx.storage.put("request", data);
    }
    return Response.json({ state: "requested" });
  }

  private async setResponse(request: Request) {
    const body = await request.json() as any;
    const data = await this.ctx.storage.get("request") as any;
    if (!data) return Response.json({ error: "Request not found" }, { status: 404 });

    data.response = body.response;
    data.responseAccountId = body.responseAccountId;
    await this.ctx.storage.put("request", data);

    return Response.json({ success: true });
  }
}
