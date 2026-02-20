import { DurableObject } from "cloudflare:workers";
import { createId } from "@paralleldrive/cuid2";

export class UserDO extends DurableObject {
  sql: any;
  sessions: Set<WebSocket> = new Set();

  constructor(ctx: DurableObjectState, env: any) {
    super(ctx, env);
    this.sql = (ctx.storage as any).getSqlite();
    this.initializeSchema();
  }

  private initializeSchema() {
    this.sql.execute(`
      CREATE TABLE IF NOT EXISTS Account (
        id TEXT PRIMARY KEY,
        publicKey TEXT UNIQUE,
        updatedAt INTEGER
      );
      CREATE TABLE IF NOT EXISTS Session (
        id TEXT PRIMARY KEY,
        tag TEXT,
        metadata TEXT,
        metadataVersion INTEGER DEFAULT 0,
        dataEncryptionKey BLOB,
        active INTEGER DEFAULT 1,
        lastActiveAt INTEGER,
        createdAt INTEGER,
        updatedAt INTEGER,
        UNIQUE(tag)
      );
      CREATE TABLE IF NOT EXISTS SessionMessage (
        id TEXT PRIMARY KEY,
        sessionId TEXT,
        localId TEXT,
        seq INTEGER,
        content TEXT,
        createdAt INTEGER,
        updatedAt INTEGER,
        UNIQUE(sessionId, localId)
      );
    `);
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;

    if (request.headers.get("Upgrade") === "websocket") {
      return this.handleWebSocket(request);
    }

    // Sessions API
    if (path === "/v1/sessions") {
      if (request.method === "GET") return this.listSessions(request);
      if (request.method === "POST") return this.createSession(request);
    }

    if (path.startsWith("/v1/sessions/") && path.endsWith("/messages")) {
      const sessionId = path.split("/")[3];
      return this.getV1Messages(sessionId);
    }

    if (path.startsWith("/v3/sessions/") && path.endsWith("/messages")) {
      const sessionId = path.split("/")[3];
      if (request.method === "GET") return this.getV3Messages(sessionId, url.searchParams);
      if (request.method === "POST") return this.sendV3Messages(sessionId, request);
    }

    if (path === "/account") {
      if (request.method === "GET") return this.getAccount();
      if (request.method === "POST") return this.upsertAccount(request);
    }

    return new Response("Not Found", { status: 404 });
  }

  private async handleWebSocket(request: Request): Promise<Response> {
    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];

    (server as any).accept();
    this.sessions.add(server);

    server.addEventListener("close", () => {
      this.sessions.delete(server);
    });

    return new Response(null, { status: 101, webSocket: client });
  }

  private async getAccount() {
    const account = this.sql.execute("SELECT * FROM Account LIMIT 1").toArray()[0];
    return Response.json(account || { error: "Not found" }, { status: account ? 200 : 404 });
  }

  private async upsertAccount(request: Request) {
    const body = await request.json() as any;
    const now = Date.now();
    this.sql.execute(`
      INSERT INTO Account (id, publicKey, updatedAt)
      VALUES (?, ?, ?)
      ON CONFLICT(publicKey) DO UPDATE SET updatedAt = excluded.updatedAt
    `, body.id || createId(), body.publicKey, now);
    return Response.json({ success: true });
  }

  private async listSessions(request: Request) {
    const sessions = this.sql.execute("SELECT * FROM Session ORDER BY updatedAt DESC LIMIT 150").toArray();
    return Response.json({
      sessions: sessions.map((s: any) => ({
        ...s,
        active: !!s.active,
        dataEncryptionKey: s.dataEncryptionKey ? btoa(String.fromCharCode(...new Uint8Array(s.dataEncryptionKey))) : null
      }))
    });
  }

  private async createSession(request: Request) {
    const body = await request.json() as any;
    const { tag, metadata, dataEncryptionKey } = body;
    const now = Date.now();

    const existing = this.sql.execute("SELECT * FROM Session WHERE tag = ?", tag).toArray()[0];
    if (existing) {
      return Response.json({
        session: {
          ...existing,
          active: !!existing.active,
          dataEncryptionKey: existing.dataEncryptionKey ? btoa(String.fromCharCode(...new Uint8Array(existing.dataEncryptionKey))) : null
        }
      });
    }

    const id = createId();
    const dek = dataEncryptionKey ? Uint8Array.from(atob(dataEncryptionKey), c => c.charCodeAt(0)) : null;

    this.sql.execute(`
      INSERT INTO Session (id, tag, metadata, dataEncryptionKey, lastActiveAt, createdAt, updatedAt)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `, id, tag, metadata, dek, now, now, now);

    const session = { id, tag, metadata, active: true, lastActiveAt: now, createdAt: now, updatedAt: now, dataEncryptionKey };

    this.broadcast({ type: "new_session", session });

    return Response.json({ session });
  }

  private async getV1Messages(sessionId: string) {
    const messages = this.sql.execute(`
      SELECT * FROM SessionMessage WHERE sessionId = ? ORDER BY createdAt DESC LIMIT 150
    `, sessionId).toArray();
    return Response.json({
      messages: messages.map((m: any) => ({
        ...m,
        content: JSON.parse(m.content)
      }))
    });
  }

  private async getV3Messages(sessionId: string, searchParams: URLSearchParams) {
    const afterSeq = parseInt(searchParams.get("after_seq") || "0");
    const limit = parseInt(searchParams.get("limit") || "100");

    const messages = this.sql.execute(`
      SELECT * FROM SessionMessage
      WHERE sessionId = ? AND seq > ?
      ORDER BY seq ASC
      LIMIT ?
    `, sessionId, afterSeq, limit + 1).toArray();

    const hasMore = messages.length > limit;
    const page = hasMore ? messages.slice(0, limit) : messages;

    return Response.json({
      messages: page.map((m: any) => ({
        ...m,
        content: JSON.parse(m.content)
      })),
      hasMore
    });
  }

  private async sendV3Messages(sessionId: string, request: Request) {
    const body = await request.json() as any;
    const { messages } = body;
    const now = Date.now();
    const results = [];
    const created = [];

    for (const msg of messages) {
      const existing = this.sql.execute("SELECT * FROM SessionMessage WHERE sessionId = ? AND localId = ?", sessionId, msg.localId).toArray()[0];
      if (existing) {
        results.push(existing);
        continue;
      }

      const maxSeqRow = this.sql.execute("SELECT MAX(seq) as maxSeq FROM SessionMessage WHERE sessionId = ?", sessionId).toArray()[0];
      const nextSeq = (maxSeqRow?.maxSeq || 0) + 1;
      const id = createId();
      const content = JSON.stringify({ t: 'encrypted', c: msg.content });

      this.sql.execute(`
        INSERT INTO SessionMessage (id, sessionId, localId, seq, content, createdAt, updatedAt)
        VALUES (?, ?, ?, ?, ?, ?, ?)
      `, id, sessionId, msg.localId, nextSeq, content, now, now);

      const newMsg = { id, sessionId, localId: msg.localId, seq: nextSeq, content: JSON.parse(content), createdAt: now, updatedAt: now };
      results.push(newMsg);
      created.push(newMsg);
    }

    if (created.length > 0) {
      this.broadcast({ type: "new_messages", sessionId, messages: created });
      this.sql.execute("UPDATE Session SET updatedAt = ?, lastActiveAt = ? WHERE id = ?", now, now, sessionId);
    }

    return Response.json({
      messages: results.map((m: any) => ({
        id: m.id,
        seq: m.seq,
        localId: m.localId,
        createdAt: m.createdAt,
        updatedAt: m.updatedAt
      }))
    });
  }

  private broadcast(payload: any) {
    const msg = JSON.stringify(payload);
    for (const ws of this.sessions) {
      try {
        ws.send(msg);
      } catch (e) {
        this.sessions.delete(ws);
      }
    }
  }
}
