/** Accepts connections and serves HTTP/1.x or HTTP/2 (via ALPN, or h2c prior-knowledge for HTTP/2-only cleartext). */

import { TcpSocket, type ISocket } from "./socket";
import { h1, H1ServerConnection } from "./h1";
import { h2, H2Connection, type H2Stream } from "./h2";
import { h2Available } from "./h2-native";
import {
    type ProtocolConnection, type ProtocolServerConfig, type ProtocolModule,
    HttpVersion, ALPN, defaultAlpnProtocols,
    type StreamPoll
} from "./protocol";
import { assert } from "../utils/assert";
import { dbg } from "./debug";
import { dnsCache } from "./dns-cache";

const console = import.meta.use('console');
const engine = import.meta.use('engine');
const os = import.meta.use('os');
const ssl = import.meta.use('ssl');
const streams = import.meta.use('streams');
const timers = import.meta.use('timers');

type Uint8Array = globalThis.Uint8Array<ArrayBuffer>;

function isTcpStream(stream: CModuleStreams.Stream): stream is CModuleStreams.TCP {
    return 'setNoDelay' in stream && 'setKeepAlive' in stream;
}

/* ------------------------------------------------------------------ */
/* Types                                                              */
/* ------------------------------------------------------------------ */

export interface ServerConfig {
    hostname?: string;
    port: number;
    path?: string;
    cert?: string;
    key?: string;
    keepAliveTimeout?: number;
    maxRequestsPerConnection?: number;
    requestTimeout?: number;
    protocols?: HttpVersion[];
    maxHeadersCount?: number;
    maxHeaderSize?: number;
    maxConnections?: number;
}

export type RequestHandler = (req: HttpRequest, res: HttpResponse) => void | Promise<void>;

export interface HttpRequest {
    method: string;
    url: string;
    httpVersion: string;
    headers: Array<[string, string]>;
    body: StreamPoll | null;
    /** Stop delivering request-body bytes while preserving the current response. */
    cancelBody(): void;
    readonly connection: {
        readonly transport: CModuleStreams.TCP | CModuleStreams.Pipe;
        readonly remoteAddress: { ip: string; port: number } | { path: string };
        close(): void;
    };
}

export interface HttpResponse {
    status: number;
    statusText: string;
    headers: Array<[string, string]>;
    writeHead(status: number, statusText?: string, headers?: Array<[string, string]>): Promise<void>;
    write(chunk: Uint8Array | string): Promise<void>;
    end(chunk?: Uint8Array | string): Promise<void>;
    upgrade(): UpgradedConnection;
    /** Subscribe to terminal transport/response-stream close; returns an unsubscribe function. */
    onTerminalClose(listener: () => void): () => void;
    close(): void;
}

export interface UpgradedConnection extends ISocket {
    socket: TcpSocket;
    sslPipe: CModuleSSL.Pipe | null;
    isClosed(): boolean;
}

/* ------------------------------------------------------------------ */
/* Protocol registry NOTE: add H3 here when ready */
/* ------------------------------------------------------------------ */

function protocolModule(version: HttpVersion): ProtocolModule | undefined {
    if (version === HttpVersion.HTTP11 || version === HttpVersion.HTTP10) return h1;
    if (version === HttpVersion.HTTP2 && h2Available()) return h2;
    return undefined;
}

/**
 * Whether this build can actually serve `v`. Must gate negotiation as well as the ALPN list:
 * an empty ALPN list reaches negotiateProtocol with `undefined`. HTTP/1.0 folds into the h1 module.
 */
function isServable(v: HttpVersion): boolean {
    return protocolModule(v) !== undefined;
}

/* ------------------------------------------------------------------ */
/* Server                                                             */
/* ------------------------------------------------------------------ */

export class Server {
    public readonly config: Required<ServerConfig>;
    public readonly handler: RequestHandler;
    public onRequestError: ((error: Error, socket: TcpSocket) => void) | null = null;

    private listener: CModuleStreams.TCP | CModuleStreams.Pipe | null = null;
    private sslContext: CModuleSSL.Context | null = null;
    private connections = new Set<ProtocolConnection>();
    // Keep transport ownership before a protocol connection exists, including TLS handshakes.
    private inflight = new Map<Promise<void>, TcpSocket>();
    private pendingConnections = new Set<TcpSocket>();
    private listening = false;
    private draining = false;
    private drainResolve: (() => void) | null = null;
    private drainPromise: Promise<void> | null = null;
    private connectionWaiters = new Set<() => void>();

    private completeConnections(): void {
        if (this.connectionCount !== 0) return;
        const waiters = [...this.connectionWaiters];
        this.connectionWaiters.clear();
        for (const resolve of waiters) resolve();
    }

    private releaseConnection(conn: ProtocolConnection): void {
        this.connections.delete(conn);
        this.completeConnections();
        if (this.draining) this._completeDrain();
    }

    private hasGracefulConnections(): boolean {
        // Upgraded sockets remain force-closeable but do not block graceful close.
        return [...this.connections].some(conn =>
            !(conn instanceof H1ServerConnection && conn.isUpgraded));
    }

    private applyDrainPolicy(conn: ProtocolConnection): void {
        if (conn instanceof H1ServerConnection || conn instanceof H2Connection) {
            conn.beginDrain();
        } else {
            conn.goaway();
        }
    }

    private closeConnections(): void {
        for (const conn of this.connections) conn.close();
        for (const socket of this.pendingConnections) socket.close();
        for (const socket of this.inflight.values()) socket.close();
        this.pendingConnections.clear();
        this.completeConnections();
    }

    private _completeDrain(): void {
        const resolveDrain = this.drainResolve;
        if (!resolveDrain || this.inflight.size !== 0 || this.hasGracefulConnections()) return;
        this.drainResolve = null;
        resolveDrain();
    }

    /**
     * Configured protocols this build can serve; used for both ALPN and negotiation so they cannot disagree.
     * Public so a caller can check after listen(); the downgrade is otherwise silent.
     */
    get effectiveProtocols(): HttpVersion[] {
        return this.config.protocols.filter(isServable);
    }

    /** Configured but not servable by this build. Empty on a complete build. */
    get unavailableProtocols(): HttpVersion[] {
        return this.config.protocols.filter(v => !isServable(v));
    }

    constructor(handler: RequestHandler, config: ServerConfig) {
        this.handler = handler;
        this.config = {
            hostname: config.hostname ?? "0.0.0.0",
            port: config.port,
            path: config.path ?? "",
            cert: config.cert ?? "",
            key: config.key ?? "",
            keepAliveTimeout: config.keepAliveTimeout ?? 60000,
            maxRequestsPerConnection: config.maxRequestsPerConnection ?? 100,
            requestTimeout: config.requestTimeout ?? 300000,
            protocols: config.protocols ?? (config.cert && config.key
                ? [HttpVersion.HTTP2, HttpVersion.HTTP11]
                : [HttpVersion.HTTP11]),
            maxHeadersCount: config.maxHeadersCount ?? 2000,
            maxHeaderSize: config.maxHeaderSize ?? 16384,
            maxConnections: config.maxConnections ?? 0,
        };
    }

    listen(): void {
        assert(!this.listening, "Server already listening");
        const servable = this.effectiveProtocols;
        const dropped = this.unavailableProtocols;
        if (dropped.length > 0) {
            dbg('http.conn', () =>
                `Server: dropping unavailable protocol(s) [${dropped.join(', ')}] from `
                + `ALPN/negotiation; serving [${servable.join(', ')}]. HTTP/2 requires `
                + `-DCNO_EMBED_EXT_H2=ON or a loadable ext:h2.`);
        }
        let sslContext: CModuleSSL.Context | null = null;
        if (this.config.cert && this.config.key) {
            const alpn = defaultAlpnProtocols(servable);
            sslContext = new ssl.Context({
                mode: "server",
                cert: this.config.cert,
                key: this.config.key,
                alpn: alpn.length > 0 ? alpn : undefined,
            });
        }
        let listener: CModuleStreams.TCP | CModuleStreams.Pipe | null = null;
        try {
            if (this.config.path) {
                const pipe = new streams.Pipe();
                listener = pipe;
                pipe.bind(this.config.path);
            } else {
                const address = dnsCache.resolveSync(this.config.hostname)[0];
                assert(address, `No address found for ${this.config.hostname}`);
                const family = address.family === 6 ? os.AF_INET6 : os.AF_INET;
                const tcp = new streams.TCP(family);
                listener = tcp;
                tcp.bind({ ip: address.ip, port: this.config.port });
            }
            listener.listen(511);
            // Update config with the actual bound port (OS-assigned when port was 0)
            if (!this.config.path) {
                const sn = (listener as CModuleStreams.TCP).sockname;
                if (sn) this.config.port = sn.port;
            }
        } catch (error) {
            try { listener?.close(); } catch {}
            throw error;
        }
        this.listener = listener;
        this.sslContext = sslContext;
        this.listening = true;
    }

    async acceptLoop(): Promise<void> {
        assert(this.listener, "Server not listening");
        const listener = this.listener;
        const proto = this.sslContext ? "https" : "http";
        dbg('http.conn', () => `Server listening on ${proto}://${this.config.hostname}:${this.config.port}`);

        listener.onconnection = (error: CModuleError.Error | undefined, client: CModuleStreams.Stream | undefined) => {
            if (error) {
                if (!this.listening || TcpSocket.isDisconnectError(error)) return;
                return console.error("Accept error:", error);
            }
            if (!client) return;
            if (!this.listening || this.draining) { client.close(); return; }
            // A transport counts as a connection from accept until either the
            // protocol is registered or the handshake/accept promise settles.
            // Counting only `connections` lets TLS handshakes bypass the cap.
            if (this.config.maxConnections > 0
                && this.connections.size + this.pendingConnections.size >= this.config.maxConnections) {
                client.close();
                return;
            }
            if (isTcpStream(client)) {
                client.setNoDelay(true);
                client.setKeepAlive(true, 1000);
            }
            const tcpSocket = new TcpSocket(client);
            this.pendingConnections.add(tcpSocket);
            const done = this.handleConnection(tcpSocket).catch((e: Error) => {
                // A rejection before registration would otherwise leak the fd.
                tcpSocket.close();
                if (!TcpSocket.isDisconnectError(e)) console.error("Connection error:", e);
            });
            this.inflight.set(done, tcpSocket);
            void done.then(() => {
                this.inflight.delete(done);
                this.pendingConnections.delete(tcpSocket);
                this.completeConnections();
                if (this.draining && this.inflight.size === 0) this._completeDrain();
            });
        };
    }

    close(): void {
        this.listening = false;
        this.closeConnections();
        this.connections.clear();
        this.listener?.close();
        this.listener = null;
    }

    private beginDrain(force: boolean): Promise<void> {
        if (this.draining) {
            if (force) {
                this.closeConnections();
                if (this.inflight.size === 0) this._completeDrain();
            }
            return this.drainPromise ?? Promise.resolve();
        }
        this.draining = true;
        this.drainPromise = new Promise<void>(resolve => { this.drainResolve = resolve; });
        this.listener?.close(); this.listener = null; this.listening = false;
        if (force) this.closeConnections();
        else {
            // Handshakes have no requests to drain and may never finish.
            for (const socket of this.pendingConnections) socket.close();
            this.pendingConnections.clear();
            for (const conn of this.connections) this.applyDrainPolicy(conn);
        }
        this.completeConnections();
        this._completeDrain();
        return this.drainPromise;
    }

    /** Stop accepting new connections and let active requests finish. */
    closeGracefully(): Promise<void> {
        return this.beginDrain(false);
    }

    /** Close HTTP connections without stopping the listener or upgraded sockets. */
    closeAllConnections(): void {
        for (const socket of this.pendingConnections) socket.close();
        this.pendingConnections.clear();
        for (const conn of this.connections) {
            if (!(conn instanceof H1ServerConnection && conn.isUpgraded)) conn.close();
        }
        this.completeConnections();
    }

    get connectionCount(): number {
        return this.pendingConnections.size + this.connections.size;
    }

    /** Wait for transports, including upgrades, independently of handler completion. */
    whenConnectionsClosed(): Promise<void> {
        return new Promise(resolve => {
            this.connectionWaiters.add(resolve);
            this.completeConnections();
        });
    }

    /** Connections still blocking graceful close, excluding upgraded sockets. */
    get hasConnections(): boolean {
        return this.pendingConnections.size > 0 || this.hasGracefulConnections();
    }

    /** Force-close all connections immediately. */
    shutdown(): Promise<void> {
        return this.beginDrain(true);
    }

    ref(): void {
        this.listener?.ref();
    }

    unref(): void {
        this.listener?.unref();
    }

    address(): { ip: string; port: number } | { path: string } | null {
        if (!this.listener) return null;
        if (this.config.path) return { path: (this.listener as CModuleStreams.Pipe).getsockname() };
        return (this.listener as CModuleStreams.TCP).sockname;
    }

    /* -------------------------------------------------------------- */
    /* Per-connection handler                                          */
    /* -------------------------------------------------------------- */

    private async handleConnection(socket: TcpSocket): Promise<void> {
        if (this.sslContext) {
            await socket.serverHandshake(this.sslContext);
        }

        const alpnProtocol = socket.alpnProtocol;
        const secure = !!this.sslContext;

        const version = this.negotiateProtocol(alpnProtocol);
        if (!version) {
            // Distinguish unsupported builds from negotiation failures.
            const unavailable = this.unavailableProtocols;
            const because = unavailable.length > 0
                ? ` — configured protocol(s) [${unavailable.join(', ')}] are not available in `
                  + `this build (HTTP/2 requires -DCNO_EMBED_EXT_H2=ON or a loadable ext:h2)`
                : '';
            console.error(
                `No supported protocol negotiated (ALPN: ${alpnProtocol})${because}`);
            socket.close();
            return;
        }

        const protoConfig: ProtocolServerConfig = {
            secure,
            alpnProtocols: defaultAlpnProtocols(this.effectiveProtocols),
            cert: this.config.cert, key: this.config.key,
            maxConcurrentStreams: 100,
            keepAliveTimeout: this.config.keepAliveTimeout,
            requestTimeout: this.config.requestTimeout,
            maxHeadersCount: this.config.maxHeadersCount,
            maxHeaderSize: this.config.maxHeaderSize,
            maxConnections: this.config.maxConnections,
        };

        const protoModule = protocolModule(version);
        if (!protoModule) throw new Error(`Unsupported HTTP protocol version: ${version}`);
        const protoConn = await protoModule.server.accept(socket, protoConfig);
        const accepted = this.pendingConnections.delete(socket);
        if (!accepted || !this.listening) {
            protoConn.close();
            this.completeConnections();
            return;
        }
        this.connections.add(protoConn);
        protoConn.on({ onClose: () => this.releaseConnection(protoConn) });

        // Every exit must release connection tracking so shutdown can drain.
        try {
            if (version === HttpVersion.HTTP2) {
                const loop = this.h2RequestLoop(protoConn as H2Connection, socket);
                // The loop installs its listeners synchronously, so drain after it starts.
                if (this.draining) this.applyDrainPolicy(protoConn);
                await loop;
                try {
                    protoConn.close();
                } catch {
                    /* already closed */
                }
                return;
            }

            protoConn.on({
                onError: (err: Error) => console.error(`Protocol error:`, err),
            });
            if (this.draining) this.applyDrainPolicy(protoConn);

            await this.h1RequestLoop(protoConn as H1ServerConnection);
            if (!(protoConn as H1ServerConnection).isUpgraded) {
                protoConn.close();
            }
        } finally {
            const upgraded = version !== HttpVersion.HTTP2
                && (protoConn as H1ServerConnection).isUpgraded;
            if (!upgraded) this.releaseConnection(protoConn);
            if (this.draining) this._completeDrain();
        }
    }

    private negotiateProtocol(alpnProtocol?: string): HttpVersion | null {
        const allowed = this.config.protocols;
        const allow = (v: HttpVersion) => allowed.includes(v) && isServable(v);

        if (alpnProtocol === ALPN.HTTP2 || alpnProtocol === ALPN.HTTP2C) {
            return allow(HttpVersion.HTTP2) ? HttpVersion.HTTP2 : null;
        }
        if (alpnProtocol === ALPN.HTTP11 || alpnProtocol === ALPN.HTTP10) {
            return allow(HttpVersion.HTTP11) ? HttpVersion.HTTP11 : null;
        }
        // No ALPN: TLS falls back to H1; cleartext may be prior-knowledge h2c
        // only when HTTP/2 is configured and H1 is not.
        if (!alpnProtocol) {
            if (!this.sslContext && allow(HttpVersion.HTTP2) && !allow(HttpVersion.HTTP11)) {
                return HttpVersion.HTTP2;
            }
            if (allow(HttpVersion.HTTP11)) return HttpVersion.HTTP11;
        }
        return null;
    }

    /* -------------------------------------------------------------- */
    /* HTTP request loop                                              */
    /* -------------------------------------------------------------- */

    private async h2RequestLoop(conn: H2Connection, socket: TcpSocket): Promise<void> {
        await new Promise<void>(resolve => {
            let connectionDone = false;
            let resolved = false;
            const handlers = new Set<Promise<void>>();
            const finish = () => {
                if (!connectionDone || resolved || handlers.size !== 0) return;
                resolved = true;
                resolve();
            };
            const markConnectionDone = () => {
                this.releaseConnection(conn);
                connectionDone = true;
                finish();
            };
            conn.on({
                onClose: markConnectionDone,
                onError: (err: Error) => {
                    if (!TcpSocket.isDisconnectError(err)) console.error('HTTP/2 protocol error:', err);
                    conn.destroy();
                    markConnectionDone();
                },
            });
            conn.onStreamOpen = stream => {
                const handler = this.handleH2Stream(stream, socket, conn).catch((e: Error) => {
                    if (!TcpSocket.isDisconnectError(e)) {
                        try {
                            if (this.onRequestError) this.onRequestError(e, socket);
                            else console.error('HTTP/2 request error:', e);
                        } catch (cbErr) {
                            console.error('onRequestError threw:', cbErr);
                        }
                    }
                    try {
                        stream.abort();
                    } catch {
                        //
                    }
                }).finally(() => {
                    handlers.delete(handler);
                    finish();
                });
                handlers.add(handler);
            };
            if (conn.isClosed()) markConnectionDone();
        });
    }

    private requestConnection(socket: TcpSocket, connection: ProtocolConnection): HttpRequest['connection'] {
        const transport = socket.socket as CModuleStreams.TCP | CModuleStreams.Pipe;
        return {
            transport,
            remoteAddress: isTcpStream(transport) ? transport.peername : { path: this.config.path },
            close: () => connection.close(),
        };
    }

    private async handleH2Stream(stream: H2Stream, socket: TcpSocket, connection: H2Connection): Promise<void> {
        await new Promise<void>((resolve, reject) => {
            stream.whenHeaders(() => resolve());
            stream.whenError(reject);
            stream.whenClosed(() => reject(new Error('HTTP/2 stream closed before request headers')));
        });
        const headers = stream.headerList ?? [];
        let method = 'GET';
        let url = '/';
        let authority: string | undefined;
        const raw: Array<[string, string]> = [];
        for (const [n, v] of headers) {
            const lower = n.toLowerCase();
            if (lower === ':method') method = v;
            else if (lower === ':path') url = v;
            else if (lower === ':authority') authority = v;
            else if (!n.startsWith(':')) raw.push([n, v]);
        }
        if (authority && !raw.some(([n]) => n.toLowerCase() === 'host')) {
            raw.push(['host', authority]);
        }
        // Web Request forbids a body on GET/HEAD.
        const body = (method === 'GET' || method === 'HEAD')
            ? null
            : this.h2BodyPoll(stream);
        const httpReq: HttpRequest = {
            method,
            url,
            httpVersion: '2.0',
            headers: raw,
            body,
            cancelBody: () => stream.cancelBody(),
            connection: this.requestConnection(socket, connection),
        };
        const httpRes = this.toH2HttpResponse(stream);
        await this.handler(httpReq, httpRes);
    }

    private h2BodyPoll(stream: H2Stream): StreamPoll {
        const gen = stream.bodyChunks();
        return async () => {
            const next = await gen.next();
            return next.done ? null : next.value;
        };
    }

    private toH2HttpResponse(stream: H2Stream): HttpResponse {
        let headersSent = false;
        let bodyless = false;
        const response: HttpResponse = {
            status: 200,
            statusText: 'OK',
            headers: [],
            writeHead: async (status: number, _statusText?: string, headers?: Array<[string, string]>) => {
                const informational = status >= 100 && status < 200;
                if (headersSent && !informational) return;
                if (!informational) headersSent = true;
                bodyless = status === 204 || status === 205 || status === 304;
                const h2h: Array<[string, string]> = [[':status', String(status)]];
                for (const [n, v] of headers ?? []) {
                    const lower = n.toLowerCase();
                    // H2 forbids connection-specific hop-by-hop headers.
                    if (lower === 'connection' || lower === 'transfer-encoding' || lower === 'keep-alive'
                        || lower === 'proxy-connection' || lower === 'upgrade') {
                        continue;
                    }
                    h2h.push([n, v]);
                }
                // Only a final bodyless status ends the stream; informational ones must not.
                stream.respond(h2h, !informational && bodyless);
            },
            write: async (chunk: Uint8Array | string) => {
                if (!headersSent) {
                    await response.writeHead(200, 'OK', [['content-type', 'application/octet-stream']]);
                }
                if (bodyless) return;
                const data = typeof chunk === 'string' ? engine.encodeString(chunk) : chunk;
                stream.sendData(data, false);
            },
            end: async (chunk?: Uint8Array | string) => {
                if (!headersSent) {
                    await response.writeHead(200, 'OK', []);
                }
                if (!bodyless && chunk !== undefined) {
                    const data = typeof chunk === 'string' ? engine.encodeString(chunk) : chunk;
                    stream.sendData(data, true);
                } else if (!bodyless) {
                    stream.sendData(new Uint8Array(0), true);
                }
                await stream.waitForLocalEnd();
            },
            upgrade: () => {
                throw new Error('HTTP/2 does not support connection upgrade');
            },
            onTerminalClose: listener => stream.whenClosed(() => {
                if (!stream.localComplete) listener();
            }),
            close: () => {
                try {
                    stream.abort();
                } catch {
                    //
                }
            },
        };
        return response;
    }

    private async h1RequestLoop(conn: H1ServerConnection): Promise<void> {
        let keepAlive = true;
        let firstRequest = true;
        let requestCount = 0;
        while (keepAlive && !conn.isClosed()) {
            const timeoutMs = firstRequest ? this.config.requestTimeout : this.config.keepAliveTimeout;
            let timedOut = false;
            let tid: number | null = timeoutMs > 0
                ? timers.setTimeout(() => { timedOut = true; conn.close(); }, timeoutMs)
                : null;
            // Tell H1 before the handler writes so the response announces Connection: close.
            if (requestCount + 1 >= this.config.maxRequestsPerConnection) conn.disableKeepAlive();
            try {
                keepAlive = await conn.handleRequest(req => this.handler({
                    ...req, connection: this.requestConnection(conn.socket, conn),
                }, this.toHttpResponse(conn)), () => {
                    // A reused connection leaves the idle keep-alive deadline behind.
                    if (!firstRequest) {
                        if (tid !== null) timers.clearTimeout(tid);
                        tid = this.config.requestTimeout > 0
                            ? timers.setTimeout(() => { timedOut = true; conn.close(); }, this.config.requestTimeout)
                            : null;
                    }
                }, () => {
                    // Timed up to end of body read (including paused consumers), not through the handler's response work.
                    if (tid !== null) { timers.clearTimeout(tid); tid = null; }
                });
                firstRequest = false;
                requestCount++;
                if (requestCount >= this.config.maxRequestsPerConnection) keepAlive = false;
            } catch (err) {
                if (!TcpSocket.isDisconnectError(err) && !timedOut) {
                    const error = err instanceof Error ? err : new Error(String(err));
                    try {
                        if (this.onRequestError) this.onRequestError(error, conn.socket);
                        else console.error("Request error:", error);
                    } catch (cbErr) { console.error("onRequestError threw:", cbErr); }
                }
                keepAlive = false;
            } finally { if (tid !== null) timers.clearTimeout(tid); }
        }
    }

    /* -------------------------------------------------------------- */
    /* Adapters: Raw for HttpRequest/Response                         */
    /* -------------------------------------------------------------- */

    private toHttpResponse(conn: H1ServerConnection): HttpResponse {
        const output = conn.currentResponse;
        return {
            status: 200, statusText: 'OK', headers: [] as Array<[string, string]>,
            writeHead: async (status: number, statusText?: string, headers?: Array<[string, string]>) => {
                await output.writeHead(status, statusText ?? 'OK', headers ?? []);
            },
            write: async (chunk: Uint8Array | string) => {
                await output.writeData(typeof chunk === 'string' ? engine.encodeString(chunk) : chunk);
            },
            end: async (chunk?: Uint8Array | string) => {
                await output.endResponse(chunk);
            },
            upgrade: () => {
                output.markUpgraded();
                let pending = conn.takeUpgradeLeftover();
                return {
                    socket: conn.socket,
                    sslPipe: conn.socket.sslPipe,
                    write: (data: Uint8Array) => conn.socket.write(data),
                    read: (size?: number) => {
                        if (pending && pending.byteLength > 0) { const data = pending; pending = null; return Promise.resolve(data); }
                        return conn.socket.read(size);
                    },
                    onReadable: (cb: (data: Uint8Array | null) => void, errHandler?: (err: Error) => void) => {
                        conn.socket.onReadable(cb, errHandler);
                        if (pending && pending.byteLength > 0) { const data = pending; pending = null; cb(data); }
                    },
                    stopReading: () => conn.socket.stopReading(),
                    serverHandshake: (ctx: CModuleSSL.Context) => conn.socket.serverHandshake(ctx),
                    clientHandshake: (ctx: CModuleSSL.Context, servername?: string) => conn.socket.clientHandshake(ctx, servername),
                    get alpnProtocol() { return conn.socket.alpnProtocol; },
                    close: () => conn.close(),
                    isClosed: () => conn.isClosed(),
                };
            },
            onTerminalClose: (listener: () => void) => conn.onTerminalClose(listener),
            close: () => output.close(),
        };
    }


    get isSecure(): boolean {
        return !!this.sslContext;
    }
}

export function createServer(handler: RequestHandler, config: ServerConfig): Server {
    return new Server(handler, config);
}
