/** HTTP/1.x protocol, low-level (raw bytes and callbacks only, no WebAPI types). Framing rules: see docs/http1-framing.md. */

import { TcpSocket } from "./socket";
import {
    type ProtocolClient, type ProtocolServer, type ProtocolConnection,
    type ProtocolStream, type RawRequest, type RawResponse,
    type ProtocolClientConfig, type ProtocolServerConfig,
    type ProtocolConnectionEvents,
    HttpVersion, ALPN,
} from "./protocol";
import { StreamingDecompressor } from "./zlib";
import {
    encodeResponseHead,
    encodeRequestHead,
    encodeChunkedFrame,
    encodeChunkedTrailer,
    wantsKeepAlive,
    connectionTokens,
} from "./h1-frame";
import { assert } from "../utils/assert";

const http = import.meta.use("http");
const engine = import.meta.use("engine");
const error = import.meta.use("error");

type Uint8Array = globalThis.Uint8Array<ArrayBuffer>;

// Hard cap on undelivered request-body bytes; must match h2.ts so neither protocol is the easier flood.
const MAX_BUFFERED_BODY_BYTES = 16 * 1024 * 1024;

// Reading pauses above this and resumes at BODY_RESUME_MARK; not reading closes the TCP window.
const BODY_HIGH_WATER_MARK = 1024 * 1024;
const BODY_RESUME_MARK = 256 * 1024;
const MAX_RESPONSE_READ_AHEAD_BYTES = 64 * 1024;

function toByteView(buf: CModuleHTTP.BufferSource): Uint8Array {
    if (buf instanceof ArrayBuffer) return new Uint8Array(buf);
    return new Uint8Array(new globalThis.Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength));
}

function decodeParserBytes(buf: CModuleHTTP.BufferSource, off: number, len: number): string {
    return engine.decodeString(toByteView(buf).slice(off, off + len));
}

// RFC 9112 permits coding lists only when chunked is the final non-empty token.
export function isChunkedEncoding(transferEncoding: string | undefined | null): boolean {
    if (!transferEncoding) return false;
    const codings = transferEncoding.split(',').map(c => c.trim().toLowerCase()).filter(Boolean);
    return codings.length > 0 && codings[codings.length - 1] === 'chunked';
}

// RFC 7230 §3.2.4: reject CR/LF/NUL in header names/values at parse time.
function validateHeader(name: string, value: string): void {
    if (/[\r\n\0]/.test(name) || /[\r\n\0]/.test(value)) {
        throw new Error(`invalid header: ${JSON.stringify(name)}`);
    }
}

// Strict: a single finite non-negative integer, else -1.
function parseContentLength(clHeader: string | undefined, reqHeaders: Array<[string, string]>): number {
    if (clHeader === undefined) return -1;
    const count = reqHeaders.filter(([n]) => n === 'content-length').length;
    if (count > 1) return -1;
    const v = clHeader.trim();
    if (!/^\d+$/.test(v)) return -1;
    const n = Number(v);
    if (!Number.isSafeInteger(n)) return -1;
    return n;
}

/* ------------------------------------------------------------------ */
/* HTTP/1.x Request Builder (low-level: strings + bytes, no URL/Headers) */
/* ------------------------------------------------------------------ */

export interface H1RequestOptions {
    method?: string;
    path?: string;
    host?: string;
    httpVersion?: string;
    headers?: Array<[string, string]>;
    body?: Uint8Array | null;
    useFullUrl?: string;
}

export class HttpRequestBuilder {
    private method: string = 'GET';
    private path: string = '/';
    private host: string = '';
    private headers: Array<[string, string]> = [];
    private body: Uint8Array | null = null;
    private useFullUrl: string | null = null;
    private httpVersion: string = '1.1';

    static DEFAULT_HEADERS: Array<[string, string]> = [
        ['accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'],
        ['accept-language', 'zh-CN,zh;q=0.9'],
        ['user-agent', 'cnojs/http'],
    ];

    constructor(options?: H1RequestOptions) {
        if (options?.method) this.method = options.method.toUpperCase();
        if (options?.path) this.path = options.path;
        if (options?.host) this.host = options.host;
        if (options?.httpVersion) this.httpVersion = options.httpVersion;
        if (options?.headers) this.headers = [...options.headers];
        if (options?.body !== undefined && options?.body !== null) this.body = options.body;
        if (options?.useFullUrl) this.useFullUrl = options.useFullUrl;
    }

    setHeader(name: string, value: string): void { this.headers.push([name.toLowerCase(), value]); }
    setBody(data: Uint8Array): void { this.body = data; }

    build(): Uint8Array {
        if (!this.host) this.host = 'localhost';
        if (!this.headers.find(([n]) => n === 'host')) this.setHeader('host', this.host);
        if (this.body && !this.headers.find(([n]) => n === 'content-length'))
            this.setHeader('content-length', String(this.body.length));
        for (const [k, v] of HttpRequestBuilder.DEFAULT_HEADERS) {
            if (!this.headers.find(([n]) => n === k)) this.headers.push([k, v]);
        }
        if (!this.headers.find(([n]) => n === 'connection')) {
            this.setHeader(
                'connection',
                wantsKeepAlive(this.httpVersion, null) ? 'keep-alive' : 'close',
            );
        }

        const path = this.useFullUrl ?? this.path;
        const headerBytes = encodeRequestHead(
            this.method,
            path,
            this.httpVersion,
            this.headers.filter(([k, v]) => Boolean(k && v)),
        );
        if (this.body) {
            const combined = new Uint8Array(headerBytes.length + this.body.length);
            combined.set(headerBytes, 0); combined.set(this.body, headerBytes.length);
            return combined;
        }
        return headerBytes;
    }

    getHeaders(): Array<[string, string]> { return this.headers; }
    getBody(): Uint8Array | null { return this.body; }
}

interface PreparedH1Request {
    head: Uint8Array;
    chunked: boolean;
    contentLength: number | null;
    hasBody: boolean;
}

function prepareH1Request(req: RawRequest): PreparedH1Request {
    const headers = req.headers.map(([name, value]) => [name.toLowerCase(), value] as [string, string]);
    const values = (name: string): string[] => headers
        .filter(([header]) => header === name)
        .map(([, value]) => value);
    const contentLengths = values('content-length');
    if (contentLengths.length > 1) throw new Error('invalid Content-Length');
    let contentLength: number | null = null;
    if (contentLengths.length === 1) {
        const value = contentLengths[0]!.trim();
        if (!/^\d+$/.test(value) || !Number.isSafeInteger(Number(value))) {
            throw new Error('invalid Content-Length');
        }
        contentLength = Number(value);
    }

    const transferEncodings = values('transfer-encoding');
    if (transferEncodings.length > 1) throw new Error('invalid Transfer-Encoding');
    let chunked = false;
    if (transferEncodings.length === 1) {
        if (contentLength !== null || !isChunkedEncoding(transferEncodings[0])) {
            throw new Error('unsupported or ambiguous Transfer-Encoding');
        }
        chunked = true;
    }

    const hasBody = req.body !== null;
    if (!hasBody && contentLength !== null && contentLength !== 0) {
        throw new Error('Content-Length requires a request body');
    }
    const httpVersion = req.httpVersion === '1.0' ? '1.0' : '1.1';
    if (hasBody && contentLength === null && !chunked) {
        if (httpVersion === '1.0') {
            throw new Error('HTTP/1.0 streaming request requires Content-Length');
        }
        headers.push(['transfer-encoding', 'chunked']);
        chunked = true;
    }
    if (chunked && httpVersion === '1.0') {
        throw new Error('chunked transfer encoding requires HTTP/1.1');
    }

    const builder = new HttpRequestBuilder({ method: req.method, path: req.url, httpVersion });
    for (const [name, value] of headers) builder.setHeader(name, value);
    return { head: builder.build(), chunked, contentLength, hasBody };
}

class H1ClientRequest {
    private bodyBytes = 0;
    private ended = false;
    private responseRead = false;
    private released = false;

    constructor(
        private readonly conn: H1ClientConnection,
        private readonly framing: PreparedH1Request,
        private readonly releaseSlot: () => void,
    ) {}

    async writeData(chunk: globalThis.Uint8Array): Promise<void> {
        if (this.ended) throw new Error('request body already ended');
        if (!this.framing.hasBody && this.framing.contentLength === null && !this.framing.chunked) {
            throw new Error('request body was not declared');
        }
        const data = toByteView(chunk as CModuleHTTP.BufferSource);
        if (data.byteLength === 0) return;
        this.bodyBytes += data.byteLength;
        if (this.framing.contentLength !== null && this.bodyBytes > this.framing.contentLength) {
            const err = new Error('request body exceeds Content-Length');
            this.abort();
            throw err;
        }
        try {
            await this.conn.writeRequestBytes(this.framing.chunked ? encodeChunkedFrame(data) : data);
        } catch (err) {
            this.abort();
            throw err;
        }
    }

    async end(chunk?: globalThis.Uint8Array): Promise<void> {
        if (this.ended) throw new Error('request body already ended');
        if (chunk !== undefined) await this.writeData(chunk);
        if (this.framing.contentLength !== null && this.bodyBytes !== this.framing.contentLength) {
            const err = new Error('request body does not match Content-Length');
            this.abort();
            throw err;
        }
        try {
            if (this.framing.chunked) await this.conn.writeRequestBytes(encodeChunkedTrailer());
            this.ended = true;
        } catch (err) {
            this.abort();
            throw err;
        }
    }

    async readResponse(): Promise<RawResponse> {
        if (!this.ended) throw new Error('request body has not ended');
        if (this.responseRead) throw new Error('response already read');
        this.responseRead = true;
        try {
            return await this.conn.readResponse();
        } catch (err) {
            this.abort();
            throw err;
        } finally {
            this.release();
        }
    }

    abort(): void {
        this.ended = true;
        this.conn.close();
        this.release();
    }

    /** Mark a connection close as terminal without recursing through `abort()`. */
    connectionClosed(): void {
        this.ended = true;
        this.release();
    }

    get isEnded(): boolean { return this.ended; }

    private release(): void {
        if (this.released) return;
        this.released = true;
        this.releaseSlot();
    }
}

/* ------------------------------------------------------------------ */
/* HTTP/1.x Response Parser (incremental, llhttp-based)               */
/* ------------------------------------------------------------------ */

export class HttpResponseParser {
    private parser: CModuleHTTP.Parser;
    private statusCode: number = 0;
    private statusText: string = '';
    private httpVersion: string = '1.1';
    private headers: Array<[string, string]> = [];
    private currentHeaderField: string = '';
    private currentHeaderValue: string | null = null;
    private bodyChunks: Uint8Array[] = [];
    private completed: boolean = false;
    private headersComplete: boolean = false;
    private interimResponse: boolean = false;
    private interimOnly = false;
    private decompressor: StreamingDecompressor | null = null;

    public onHeadersComplete?: (statusCode: number, headers: Array<[string, string]>) => void;
    public onData?: (chunk: Uint8Array) => void;
    public onComplete?: () => void;
    public onError?: (error: Error) => void;

    constructor() { this.parser = new http.Parser(http.RESPONSE); this.setupCallbacks(); }

    private resetMessage(): void {
        this.statusCode = 0; this.statusText = ''; this.headers = [];
        this.currentHeaderField = ''; this.currentHeaderValue = null;
        this.headersComplete = false; this.interimResponse = false;
        this.decompressor = null;
    }

    private setupCallbacks(): void {
        this.parser.onMessageBegin = () => this.resetMessage();
        this.parser.onStatus = (buf, off, len) => {
            this.statusText += decodeParserBytes(buf, off, len);
        };
        this.parser.onHeaderField = (buf, off, len) => {
            if (this.currentHeaderValue !== null) this.commitHeader();
            this.currentHeaderField += decodeParserBytes(buf, off, len);
        };
        this.parser.onHeaderValue = (buf, off, len) => {
            this.currentHeaderValue = (this.currentHeaderValue ?? '') + decodeParserBytes(buf, off, len);
        };
        this.parser.onHeadersComplete = () => {
            this.commitHeader();
            const { status: nextStatus, httpMajor, httpMinor } = this.parser.state;
            if (this.interimResponse && nextStatus >= 200) {
                this.statusText = '';
                this.headers = [];
                this.currentHeaderField = ''; this.currentHeaderValue = null;
            }
            this.statusCode = nextStatus; this.headersComplete = true;
            this.interimOnly = false;
            if (!this.statusText) this.statusText = strstatus(this.statusCode);
            this.interimResponse = this.statusCode >= 100 && this.statusCode < 200 && this.statusCode !== 101;
            this.httpVersion = `${httpMajor}.${httpMinor}`;
            if (!this.interimResponse) {
                const ce = this.headers.find(([n]) => n === 'content-encoding');
                if (ce) this.decompressor = new StreamingDecompressor(ce[1]);
                this.onHeadersComplete?.(this.statusCode, this.headers);
            }
        };
        this.parser.onBody = (buf, off, len) => {
            let view = toByteView(buf).slice(off, off + len);
            if (this.decompressor?.isActive) view = this.decompressor.decompress(view);
            if (!this.onData) this.bodyChunks.push(view);
            this.onData?.(view);
        };
        this.parser.onMessageComplete = () => {
            if (this.interimResponse) {
                this.resetMessage();
                this.interimOnly = true;
                return;
            }
            // Trailer validation turns compressed truncation into an error.
            try {
                const tail = this.decompressor?.finish() ?? new Uint8Array(0);
                if (tail.length > 0) {
                    if (!this.onData) this.bodyChunks.push(tail);
                    this.onData?.(tail);
                }
            } catch (err) {
                const e = err instanceof Error ? err : new Error(String(err));
                if (this.onError) { this.onError(e); return; }
                throw e;
            }
            this.completed = true; this.onComplete?.();
            // Stop at the message end so pipelined/upgrade bytes stay unconsumed.
            this.parser.pause();
        };
    }

    private commitHeader(): void {
        if (this.currentHeaderValue === null) return;
        const name = this.currentHeaderField.toLowerCase();
        const value = this.currentHeaderValue;
        validateHeader(name, value);
        this.headers.push([name, value]);
        this.currentHeaderField = '';
        this.currentHeaderValue = null;
    }

    feed(data: Uint8Array): CModuleHTTP.ParserExecuteResult | undefined {
        try {
            const result = this.parser.execute(data.buffer.slice(data.byteOffset, data.byteLength + data.byteOffset));
            if (result.errno !== 0) {
                if (result.name === 'HPE_PAUSED' || result.name === 'HPE_PAUSED_UPGRADE') return result;
                const e = new Error(`HTTP parse error: ${result.reason}`); if (this.onError) this.onError(e); else throw e;
            }
            // Reset only when an informational response occupied this buffer alone.
            if (this.interimOnly && !this.headersComplete) {
                this.parser.reset(http.RESPONSE);
                this.setupCallbacks();
                this.resetMessage();
                this.completed = false;
                this.interimOnly = false;
            }
            return result;
        } catch (err) { if (this.onError) this.onError(err as Error); else throw err; }
    }

    /**
     * Signal EOF to llhttp (needed for close-delimited responses). Leaves `isCompleted`
     * false when EOF truncated a framed body, so the caller sees the truncation.
     */
    finishOnEof(): void {
        try {
            this.parser.finish();
        } catch { /* llhttp rejected the EOF state; isCompleted stays false */ }
    }

    getStatusCode(): number { assert(this.statusCode, "Response not completed"); return this.statusCode; }
    getHttpVersion(): string { return this.httpVersion; }
    get isHttp10(): boolean { return this.httpVersion === '1.0'; }
    getStatusText(): string { assert(this.statusCode, "Response not completed"); return this.statusText || "Unknown"; }
    getHeaders(): Array<[string, string]> { assert(this.statusCode, "Response not completed"); return this.headers; }
    getBodyChunks(): Uint8Array[] { const t = this.bodyChunks; this.bodyChunks = []; return t; }
    get isCompleted(): boolean { return this.completed; }
    get isHeadersComplete(): boolean { return this.headersComplete; }

    reset(): void {
        this.parser.reset(http.RESPONSE);
        this.resetMessage();
        this.httpVersion = '1.1'; this.bodyChunks = [];
        this.completed = false;
        this.interimOnly = false;
        this.onComplete = this.onData = this.onError = this.onHeadersComplete = undefined;
    }
}

/* ------------------------------------------------------------------ */
/* H1 Stream                                                          */
/* ------------------------------------------------------------------ */

class H1Stream implements ProtocolStream {
    readonly id: number | string = 0;
    private conn: H1ServerConnection | H1ClientConnection;
    private serverResponse: H1ServerResponse | null;
    private serverRequest: Promise<RawRequest> | null;
    private clientRequest: H1ClientRequest | null = null;
    private clientHeadStarted = false;
    private clientFinished = false;
    constructor(conn: H1ServerConnection | H1ClientConnection, isServer: boolean) {
        this.conn = conn;
        this.serverResponse = isServer ? (conn as H1ServerConnection).currentResponse : null;
        this.serverRequest = isServer ? (conn as H1ServerConnection).readRequest() : null;
    }

    async writeHead(data: RawRequest | RawResponse): Promise<void> {
        if (this.serverResponse) {
            const res = data as RawResponse;
            await this.serverResponse.writeHead(res.status, res.statusText, res.headers);
        } else {
            if (this.clientHeadStarted || this.clientFinished) {
                throw new Error('request headers already sent');
            }
            this.clientHeadStarted = true;
            this.clientRequest = await (this.conn as H1ClientConnection).beginRequest(data as RawRequest);
        }
    }
    async writeData(data: Uint8Array): Promise<void> {
        if (this.serverResponse) await this.serverResponse.writeData(data);
        else {
            if (!this.clientRequest) throw new Error('request headers have not been sent');
            await this.clientRequest.writeData(data);
        }
    }
    async end(data?: Uint8Array): Promise<void> {
        if (this.serverResponse) await this.serverResponse.endResponse(data);
        else {
            if (!this.clientRequest) throw new Error('request headers have not been sent');
            await this.clientRequest.end(data);
        }
    }
    async readMessage(): Promise<RawRequest | RawResponse> {
        if (this.serverRequest) return this.serverRequest;
        if (!this.clientRequest) throw new Error('request headers have not been sent');
        const response = await this.clientRequest.readResponse();
        this.clientRequest = null;
        this.clientFinished = true;
        return response;
    }
    abort(code?: number): void { this.close(); }
    close(): void {
        if (this.serverResponse) this.serverResponse.close();
        else this.conn.close();
    }
}

/* ------------------------------------------------------------------ */
/* H1 Server Connection                                               */
/* ------------------------------------------------------------------ */

export interface H1ServerRequest extends RawRequest {
    cancelBody(): void;
}

class H1RequestBody {
    private chunks: Uint8Array[] = [];
    private buffered = 0;
    private polled = false;
    private drain: PromiseWithResolvers<void> | null = null;
    private pending: PromiseWithResolvers<Uint8Array | null> | null = null;
    private failure: Error | undefined;
    private cancelled = false;
    private finished = false;

    get ended(): boolean { return this.finished; }
    push(chunk: Uint8Array): boolean {
        if (this.cancelled) return true;
        if (this.pending) {
            const pending = this.pending;
            this.pending = null;
            pending.resolve(chunk);
            return true;
        }
        this.chunks.push(chunk);
        this.buffered += chunk.byteLength;
        return this.buffered <= MAX_BUFFERED_BODY_BYTES;
    }

    poll(): Promise<Uint8Array | null> {
        if (this.cancelled) return Promise.resolve(null);
        this.polled = true;
        const chunk = this.chunks.shift();
        if (chunk !== undefined) {
            this.buffered -= chunk.byteLength;
            if (this.buffered <= BODY_RESUME_MARK) this.resume();
            return Promise.resolve(chunk);
        }
        if (this.failure) return Promise.reject(this.failure);
        if (this.ended) return Promise.resolve(null);
        if (this.pending) return Promise.reject(new Error('request body read already pending'));
        this.pending = Promise.withResolvers<Uint8Array | null>();
        return this.pending.promise;
    }

    waitForSpace(): Promise<void> | undefined {
        if (this.polled && this.buffered >= BODY_HIGH_WATER_MARK) {
            return (this.drain ??= Promise.withResolvers<void>()).promise;
        }
    }

    finish(failure?: Error): void {
        if (this.ended) return;
        this.finished = true;
        this.failure = failure;
        const pending = this.pending;
        this.pending = null;
        if (failure) this.discard();
        else this.resume();
        if (failure) pending?.reject(failure);
        else pending?.resolve(null);
    }

    discard(): void {
        this.chunks = [];
        this.buffered = 0;
        this.resume();
    }

    cancel(): void {
        if (this.cancelled) return;
        this.cancelled = true;
        this.discard();
        const pending = this.pending;
        this.pending = null;
        pending?.resolve(null);
    }

    private resume(): void {
        const drain = this.drain;
        this.drain = null;
        drain?.resolve();
    }
}

export class H1ServerResponse {
    private _headersSent = false;
    private ended = false;
    private writable = true;
    private finalHeadQueued = false;
    private chunkedEncoding = false;
    private endPromise: Promise<void> | null = null;
    private writeQueue: Promise<void> = Promise.resolve();
    private bodyBytes = 0;
    private contentLength: number | null = null;
    private framed = false;
    private bodyless = false;
    private failure: Error | null = null;

    constructor(
        private connection: H1ServerConnection | null,
        private readonly method: string,
        private readonly httpVersion: string,
        public keepAlive: boolean,
        private readonly keepAliveTimeoutMs: number,
    ) {}

    get headersSent(): boolean { return this._headersSent; }

    private requireConnection(): H1ServerConnection {
        if (this.failure) throw this.failure;
        if (!this.connection) throw new Error('Response already ended');
        return this.connection;
    }

    private enqueue(operation: () => Promise<void>): Promise<void> {
        const write = this.writeQueue.then(operation);
        this.writeQueue = write.catch(error => {
            this.fail(error instanceof Error ? error : new Error(String(error)));
        });
        return write;
    }

    private async writeBytes(bytes: Uint8Array): Promise<void> {
        const connection = this.requireConnection();
        try {
            await connection.socket.write(bytes);
        } catch (err) {
            const fault = err instanceof Error ? err : new Error(String(err));
            connection.markTransportError(fault);
            throw fault;
        }
    }

    async writeHead(status: number, statusText: string, headers: Array<[string, string]>): Promise<void> {
        this.requireConnection();
        if (!this.writable) throw new Error('Response already ended');
        const informational = status >= 100 && status < 200 && status !== 101;
        if (this._headersSent || this.finalHeadQueued) throw new Error('Headers already sent');
        if (!informational) this.finalHeadQueued = true;
        return this.enqueue(() => this.sendHead(status, statusText, headers));
    }

    private async sendHead(status: number, statusText: string, headers: Array<[string, string]>): Promise<void> {
        this.requireConnection();
        const informational = status >= 100 && status < 200 && status !== 101;
        if (this._headersSent) throw new Error('Headers already sent');
        // Never mutate a handler-owned reusable header list.
        headers = headers.map(([name, value]) => [name, value] as [string, string]);
        if (informational) {
            await this.writeBytes(encodeResponseHead('1.1', status, statusText, headers));
            return;
        }
        const headerValue = (name: string): string | undefined =>
            headers.find(([field]) => field.toLowerCase() === name)?.[1];
        const hasHeader = (name: string): boolean =>
            headers.some(([field]) => field.toLowerCase() === name);
        const isBodyForbiddenStatus = (status >= 100 && status < 200)
            || status === 204 || status === 205 || status === 304;
        this.bodyless = isBodyForbiddenStatus || this.method === 'HEAD';
        if (isBodyForbiddenStatus) {
            headers = headers.filter(([name]) => {
                const key = name.toLowerCase();
                return key !== 'content-encoding' && key !== 'transfer-encoding';
            });
            this.chunkedEncoding = false;
        }
        const contentLengths = headers.filter(([name]) => name.toLowerCase() === 'content-length');
        if (contentLengths.length > 1) throw new Error('invalid Content-Length');
        if (contentLengths.length === 1) {
            const value = contentLengths[0]![1].trim();
            if (!/^\d+$/.test(value) || !Number.isSafeInteger(Number(value))) {
                throw new Error('invalid Content-Length');
            }
            this.contentLength = Number(value);
        }
        const transferEncoding = headerValue('transfer-encoding');
        if (transferEncoding && contentLengths.length > 0 && !isBodyForbiddenStatus) {
            throw new Error('Content-Length cannot be combined with Transfer-Encoding');
        }
        if (transferEncoding !== undefined && !isChunkedEncoding(transferEncoding)) throw new Error('unsupported Transfer-Encoding');
        if (isChunkedEncoding(transferEncoding)) this.chunkedEncoding = true;
        if (connectionTokens(headerValue('connection')).includes('close')) this.keepAlive = false;
        const needsFraming = !isBodyForbiddenStatus && this.method !== 'HEAD'
            && !this.chunkedEncoding && !hasHeader('content-length');
        const isUpgradeResponse = status === 101 && hasHeader('upgrade');
        if (needsFraming) {
            if (this.httpVersion === '1.0' || hasHeader('transfer-encoding')) this.keepAlive = false;
            else this.chunkedEncoding = true;
        }
        this.framed = !needsFraming || this.chunkedEncoding;
        if (this.bodyless) this.contentLength = null;
        let outHeaders = headers.slice();
        if (needsFraming && this.chunkedEncoding) outHeaders.push(['transfer-encoding', 'chunked']);
        if (!hasHeader('connection')) {
            outHeaders.push(['Connection', this.keepAlive ? 'keep-alive' : 'close']);
        } else if (!this.keepAlive && !isUpgradeResponse) {
            outHeaders = outHeaders.filter(([name]) => name.toLowerCase() !== 'connection');
            outHeaders.push(['Connection', 'close']);
        }
        if (this.keepAlive && !hasHeader('keep-alive') && this.keepAliveTimeoutMs > 0) {
            const seconds = Math.max(1, Math.floor(this.keepAliveTimeoutMs / 1000));
            outHeaders.push(['Keep-Alive', `timeout=${seconds}`]);
        }
        await this.writeBytes(encodeResponseHead('1.1', status, statusText, outHeaders));
        this._headersSent = true;
    }

    async writeData(chunk: Uint8Array | string): Promise<void> {
        this.requireConnection();
        if (!this.writable) throw new Error('Response already ended');
        if (!this._headersSent) this.finalHeadQueued = true;
        return this.enqueue(() => this.sendData(chunk));
    }

    private async sendData(chunk: Uint8Array | string): Promise<void> {
        this.requireConnection();
        if (!this._headersSent) await this.sendHead(200, 'OK', []);
        if (this.bodyless) return;
        const data = typeof chunk === 'string' ? engine.encodeString(chunk) : chunk;
        if (data.byteLength === 0) return;
        if (this.contentLength !== null && this.bodyBytes + data.byteLength > this.contentLength) {
            const fault = new Error('response body exceeds Content-Length');
            this.requireConnection().markTransportError(fault);
            throw fault;
        }
        this.bodyBytes += data.byteLength;
        await this.writeBytes(this.chunkedEncoding ? encodeChunkedFrame(data) : data);
    }

    async endResponse(chunk?: Uint8Array | string): Promise<void> {
        if (this.endPromise) return this.endPromise;
        if (this.ended) return;
        this.requireConnection();
        if (!this.writable) throw new Error('Response already ended');
        this.writable = false;
        if (!this._headersSent) this.finalHeadQueued = true;
        this.endPromise = this.enqueue(async () => {
            this.requireConnection();
            if (chunk !== undefined) await this.sendData(chunk);
            else if (!this._headersSent) await this.sendHead(200, 'OK', [['content-length', '0']]);
            if (this.bodyless) this.chunkedEncoding = false;
            else {
                if (this.chunkedEncoding) {
                    await this.writeBytes(encodeChunkedTrailer());
                    this.chunkedEncoding = false;
                } else if (!this.framed) this.keepAlive = false;
                if (this.contentLength !== null && this.bodyBytes !== this.contentLength) {
                    const fault = new Error('response body does not match Content-Length');
                    this.requireConnection().markTransportError(fault);
                    throw fault;
                }
            }
            this.ended = true;
        });
        return this.endPromise;
    }

    close(): void {
        if (!this.ended) this.connection?.close();
    }

    markUpgraded(): void {
        const connection = this.requireConnection();
        if (!this.writable) throw new Error('Response already ended');
        connection.markUpgraded();
    }

    fail(fault: Error): void {
        this.failure ??= fault;
        this.writable = false;
        this.keepAlive = false;
    }

    detach(): void {
        this.writable = false;
        if (!this.failure) this.ended = true;
        this.connection = null;
    }

    async release(): Promise<void> {
        try {
            if (!this.ended && !this.failure) await this.endResponse();
            this.writable = false;
            await this.writeQueue;
            if (this.failure) throw this.failure;
        } finally {
            this.detach();
        }
    }
}

export class H1ServerConnection implements ProtocolConnection {
    readonly version = HttpVersion.HTTP11;
    readonly secure: boolean;
    readonly socket: TcpSocket;
    /** Idle keep-alive timeout (ms); Node emits Keep-Alive: timeout=<sec> from this. */
    private keepAliveTimeoutMs: number;
    private maxHeadersCount: number;
    /** Byte budget for the whole head (request line + field names + values). */
    private maxHeaderSize: number;
    /** Head bytes seen so far this request; compared against maxHeaderSize incrementally. */
    private headerBytes = 0;
    private parser: CModuleHTTP.Parser;
    private method = ''; private url = ''; private reqHeaders: Array<[string, string]> = [];
    private headerField = ''; private headerValue: string | null = null; private headersOk = false;
    private expectBody = false; private contentLength = 0; private chunked = false;
    private bodyRead = 0;
    private response: H1ServerResponse | null = null;
    /** Header-block fault (oversized headers, bad framing) — answer 400, never run the handler. */
    private requestError: Error | null = null;
    /** Status to answer a rejected header block with (431 for an oversized head). */
    private requestErrorStatus = 400;
    /** Chunked trailer fields; kept out of reqHeaders so they cannot forge request headers. */
    private trailers: Array<[string, string]> = [];
    /** Server loop said this is the last request — response must announce Connection: close. */
    private forceClose = false;
    private requestCount = 0; private keepAlive = true; private requestHttpVersion = '1.1';
    private _closed = false;
    private _upgraded = false;
    /** Subscribers notified exactly once when the H1 transport reaches terminal close. */
    private terminalCloseListeners = new Set<() => void>();
    private upgradeLeftover: Uint8Array | null = null;
    private pendingInput: Uint8Array | null = null;
    private responseReadCleanup: (() => void) | null = null;
    private events: ProtocolConnectionEvents = { onstream: null, onError: null, onClose: null, onGoaway: null, onSettings: null };
    private requestBody: H1RequestBody | null = null;
    /** Peer/transport fault observed on read — writers must see the same coded error. */
    private transportError: Error | null = null;
    /** True while a request handler is parsing, reading, or writing. */
    private requestInProgress = false;

    constructor(socket: TcpSocket, secure: boolean, keepAliveTimeoutMs = 5000, maxHeadersCount: number = 2000, maxHeaderSize: number = 16384) {
        this.socket = socket;
        this.secure = secure;
        this.keepAliveTimeoutMs = keepAliveTimeoutMs;
        this.maxHeadersCount = maxHeadersCount;
        this.maxHeaderSize = maxHeaderSize;
        this.parser = new http.Parser(http.REQUEST);
        this.setupParser();
    }

    isClosed(): boolean { return this._closed; }

    get currentResponse(): H1ServerResponse {
        assert(this.response, 'No active HTTP response');
        return this.response;
    }

    /** Subscribe to terminal H1 transport close. Late subscribers run once immediately. */
    onTerminalClose(listener: () => void): () => void {
        if (this._closed) {
            listener();
            return () => {};
        }
        this.terminalCloseListeners.add(listener);
        return () => this.terminalCloseListeners.delete(listener);
    }

    /** Stop keep-alive reuse; close now only when no request is active. */
    beginDrain(): void {
        this.forceClose = true;
        this.keepAlive = false;
        if (this.response) this.response.keepAlive = false;
        // Node's server.close() does not own upgraded sockets; only force shutdown close()s them.
        if (!this._upgraded && !this.requestInProgress) this.close();
    }

    private peerClosedError(): Error {
        return error.Error(error.errno.EOF);
    }

    markTransportError(err: Error): void {
        if (!this.transportError) this.transportError = err;
        this.response?.fail(this.transportError);
    }

    private watchPendingResponse(): () => void {
        if (this._closed || this._upgraded) return () => {};
        const chunks = this.pendingInput ? [this.pendingInput] : [];
        let buffered = this.pendingInput?.byteLength ?? 0;
        if (buffered >= MAX_RESPONSE_READ_AHEAD_BYTES) return () => {};
        this.pendingInput = null;
        let stopped = false;
        const stop = () => {
            if (stopped) return;
            stopped = true;
            this.socket.stopReading();
            this.pendingInput = chunks.length ? mergeChunks(chunks) : null;
            chunks.length = 0;
            if (this.responseReadCleanup === stop) this.responseReadCleanup = null;
        };
        this.responseReadCleanup = stop;
        // An idle response must still see peer EOF; keep only bounded pipelined input.
        this.socket.onReadable(data => {
            if (data === null) {
                stop();
                this.close();
                return;
            }
            chunks.push(data);
            buffered += data.byteLength;
            if (buffered >= MAX_RESPONSE_READ_AHEAD_BYTES) stop();
        }, err => {
            this.markTransportError(err);
            stop();
            this.close();
        });
        return stop;
    }

    private failBody(err: Error): void {
        this.markTransportError(err);
        // Before the declared body length, a disconnect is truncation, not a clean EOF.
        if (TcpSocket.isDisconnectError(err) && !this.bodyIncomplete()) {
            this.requestBody?.discard();
            this.requestBody?.finish();
            this.close();
            return;
        }
        if (TcpSocket.isDisconnectError(err)) {
            err = Object.assign(
                new Error('request body truncated: peer closed before the declared body length'),
                { code: 'ECONNRESET' },
            );
        }
        this.requestBody?.finish(err);
        if (TcpSocket.isDisconnectError(err)) this.close();
    }

    /** Whether the message finished short of what its framing promised (only called before completion). */
    private bodyIncomplete(): boolean {
        if (!this.expectBody) return false;
        // Chunked ends only at the 0-chunk, so not being completed means short.
        if (this.chunked) return true;
        return this.bodyRead < this.contentLength;
    }

    /** Bad header block: stop parsing here so the handler never sees the request. */
    private rejectHeaders(err: Error, status = 400): void {
        if (!this.requestError) { this.requestError = err; this.requestErrorStatus = status; }
        this.parser.pause();
    }

    /**
     * Charge head bytes as they arrive. Required: llhttp has no head limit and
     * maxHeadersCount is only checked at onHeadersComplete, so without this an endless
     * header block grows unbounded. Node caps the same total at maxHeaderSize and answers 431.
     */
    private chargeHeaderBytes(n: number): boolean {
        if (this.maxHeaderSize <= 0) return true;
        this.headerBytes += n;
        if (this.headerBytes <= this.maxHeaderSize) return true;
        this.rejectHeaders(
            new Error(`request head exceeds ${this.maxHeaderSize} bytes`),
            431,
        );
        return false;
    }

    /** Minimal close-delimited error response for a rejected header block. */
    private async rejectRequest(status: number, statusText: string): Promise<void> {
        this.keepAlive = false;
        try {
            await this.socket.write(encodeResponseHead(this.requestHttpVersion, status, statusText, [
                ['Content-Length', '0'],
                ['Connection', 'close'],
            ]));
        } catch { /* peer already gone */ }
    }

    private setupParser(): void {
        this.parser.onUrl = (buf, off, len) => {
            // The target counts too: it is what an attacker grows when sending no headers.
            if (!this.chargeHeaderBytes(len)) return;
            this.url += decodeParserBytes(buf, off, len);
        };
        this.parser.onHeaderField = (buf, off, len) => {
            if (!this.chargeHeaderBytes(len)) return;
            if (this.headerValue !== null) this.commitRequestHeader();
            this.headerField += decodeParserBytes(buf, off, len);
        };
        this.parser.onHeaderValue = (buf, off, len) => {
            if (!this.chargeHeaderBytes(len)) return;
            this.headerValue = (this.headerValue ?? '') + decodeParserBytes(buf, off, len);
        };
        this.parser.onHeadersComplete = () => {
            this.commitRequestHeader();
            this.method = HTTP_METHODS[this.parser.state.method] ?? 'UNKNOWN'; this.headersOk = true;
            if (this.maxHeadersCount > 0 && this.reqHeaders.length > this.maxHeadersCount) {
                this.rejectHeaders(new Error(`request exceeds max headers (${this.maxHeadersCount})`));
                return;
            }
            const connH = this.reqHeaders.find(([n]) => n === 'connection')?.[1];
            const ver = `${this.parser.state.httpMajor}.${this.parser.state.httpMinor}`;
            this.requestHttpVersion = ver;
            this.keepAlive = wantsKeepAlive(ver, connH) && !this.forceClose;
            const cl = this.reqHeaders.find(([n]) => n === 'content-length')?.[1];
            const te = this.reqHeaders.find(([n]) => n === 'transfer-encoding')?.[1];
            if (te !== undefined && (!isChunkedEncoding(te) || cl !== undefined)) {
                this.rejectHeaders(new Error('unsupported or ambiguous Transfer-Encoding'));
                return;
            }
            if (isChunkedEncoding(te)) {
                this.chunked = true; this.expectBody = true;
            } else if (cl) {
                const len = parseContentLength(cl, this.reqHeaders);
                if (len < 0) { this.rejectHeaders(new Error('invalid Content-Length')); return; }
                this.contentLength = len; this.expectBody = len > 0;
            }
        };
        this.parser.onBody = (buf, off, len) => {
            const body = this.requestBody;
            if (!body || body.ended || this._closed) return;
            // Counts bytes actually delivered, so truncation can be told from clean EOF.
            this.bodyRead += len;
            if (!body.push(toByteView(buf).slice(off, off + len))) {
                body.finish(Object.assign(
                    new Error(`request body exceeds ${MAX_BUFFERED_BODY_BYTES} buffered bytes`),
                    { code: 'ERR_HTTP_REQUEST_BODY_TOO_LARGE' },
                ));
                this.keepAlive = false;
                if (this.response) this.response.keepAlive = false;
                this.parser.pause();
            }
        }
        this.parser.onMessageComplete = () => {
            // llhttp does not emit onHeadersComplete for the trailer block, so the last
            // trailer pair has no following field callback to flush it.
            this.commitRequestHeader();
            this.requestBody?.finish();
            this.parser.pause();
        };
    }

    private commitRequestHeader(): void {
        if (this.headerValue === null) return;
        const name = this.headerField.toLowerCase();
        const value = this.headerValue;
        validateHeader(name, value);
        // After the header block these are trailers; keep them out of reqHeaders so they cannot forge request headers.
        if (this.headersOk) this.trailers.push([name, value]);
        else this.reqHeaders.push([name, value]);
        this.headerField = '';
        this.headerValue = null;
    }

    async handleRequest(handler: (req: H1ServerRequest, res: RawResponse) => void | Promise<void>, onHeaders?: () => void, onBodyComplete?: () => void): Promise<boolean> {
        try {
            return await this.readAndHandleRequest(handler, onHeaders, onBodyComplete);
        } catch (error) {
            const fault = error instanceof Error ? error : new Error(String(error));
            this.markTransportError(fault);
            this.requestBody?.finish(fault);
            this.close();
            throw fault;
        } finally {
            this.response?.detach();
            this.response = null;
            this.requestBody = null;
            this.requestInProgress = false;
        }
    }

    private async readAndHandleRequest(handler: (req: H1ServerRequest, res: RawResponse) => void | Promise<void>, onHeaders?: () => void, onBodyComplete?: () => void): Promise<boolean> {
        this.requestInProgress = false;
        this.method = ''; this.url = ''; this.reqHeaders = []; this.headerField = ''; this.headerValue = null; this.headersOk = false;
        this.expectBody = false; this.contentLength = 0; this.chunked = false; this.bodyRead = 0;
        this.requestHttpVersion = '1.1';
        this.requestError = null; this.requestErrorStatus = 400; this.trailers = [];
        this.headerBytes = 0;
        this.transportError = null;
        const body = this.requestBody = new H1RequestBody();

        const req: H1ServerRequest = {
            method: '', url: '', httpVersion: this.requestHttpVersion,
            headers: this.reqHeaders, body: null,
            cancelBody: () => body.cancel(),
        };
        const res: RawResponse = {
            status: 200, statusText: 'OK', headers: [], body: null
        };
        let handlePromise: Promise<void> | undefined;
        let responsePromise: Promise<void> | undefined;
        let handlerStarted = false;

        while (!body.ended) {
            const drain = body.waitForSpace();
            if (drain) {
                await drain;
                if (body.ended) break;
            }
            let data = this.pendingInput;
            this.pendingInput = null;
            if (data === null) {
                try {
                    data = await this.socket.read();
                } catch (err) {
                    const e = err instanceof Error ? err : new Error(String(err));
                    if (!this.headersOk) {
                        this.markTransportError(e);
                        if (TcpSocket.isDisconnectError(e)) {
                            this.requestInProgress = false;
                            return false;
                        }
                        this.requestInProgress = false;
                        throw e;
                    }
                    this.failBody(e);
                    break;
                }
            }
            if (data === null) {
                if (!this.headersOk) {
                    this.requestInProgress = false;
                    return false;
                }
                this.failBody(this.peerClosedError());
                break;
            }
            if (data.length === 0) continue;
            this.requestInProgress = true;

            const r = this.parser.execute(data.buffer.slice(data.byteOffset, data.byteLength + data.byteOffset));

            // A rejected header block must never reach the handler.
            if (this.requestError && !handlerStarted) {
                body.finish();
                const status = this.requestErrorStatus;
                await this.rejectRequest(status, status === 431 ? 'Request Header Fields Too Large' : 'Bad Request');
                this.requestInProgress = false;
                return false;
            }
            if (this.requestError && handlerStarted && !body.ended) {
                this.failBody(this.requestError);
                this.keepAlive = false;
                if (this.response) this.response.keepAlive = false;
            }

            if (this.headersOk && !handlerStarted) {
                handlerStarted = true;
                this.response = new H1ServerResponse(this, this.method, this.requestHttpVersion, this.keepAlive, this.keepAliveTimeoutMs);
                onHeaders?.();
                req.method = this.method;
                req.url = this.url;
                req.httpVersion = this.requestHttpVersion;
                if (this.expectBody) req.body = () => body.poll();
                handlePromise = Promise.resolve(handler(req, res));
                const response = this.response;
                responsePromise = handlePromise.then(() => response.release());
                // The parser may still be draining the request while the response writes.
                void responsePromise.catch(error => {
                    if (this.response !== response) return;
                    const fault = error instanceof Error ? error : new Error(String(error));
                    this.markTransportError(fault);
                    body.finish(fault);
                    this.close();
                });
            }

            if (r.errno !== 0) {
                const consumed = r.bytesConsumed;
                if (consumed < data.byteLength) {
                    this.pendingInput = data.subarray(consumed);
                }
                if (r.name === 'HPE_PAUSED') {
                    if (this.parser.state.upgrade) {
                        this.upgradeLeftover = this.pendingInput;
                        this.pendingInput = null;
                        this.keepAlive = false;
                    }
                    break;
                }
                if (r.name === 'HPE_PAUSED_UPGRADE') {
                    this.upgradeLeftover = this.pendingInput;
                    this.pendingInput = null;
                    this.keepAlive = false;
                    break;
                }
                const parseError = new Error(`Parse error: ${r.reason}`);
                this.failBody(parseError);
                // The running handler awaits the body we just failed; nothing else awaits it.
                if (handlePromise) handlePromise.catch(() => { /* reported via body error */ });
                // Malformed framing before any handler ran: answer 400 instead of a bare FIN.
                else await this.rejectRequest(400, 'Bad Request');
                this.requestInProgress = false;
                throw parseError;
            }
        }

        if (!body.ended) body.finish();
        this.requestBody = null;
        this.parser.reset(http.REQUEST); this.requestCount++;
        onBodyComplete?.();
        const terminal = Promise.withResolvers<void>();
        const removeClose = this.onTerminalClose(() => terminal.resolve());
        let stopWatching: (() => void) | undefined;
        try {
            stopWatching = this.watchPendingResponse();
            const response = this.response;
            const finished = responsePromise ?? Promise.resolve(handlePromise).then(() => response?.release());
            await Promise.race([finished, terminal.promise]);
        } finally {
            stopWatching?.();
            removeClose();
            this.requestInProgress = false;
        }
        if (this.transportError || this._closed) return false;
        return !this._upgraded && this.keepAlive && (!this.response || this.response.keepAlive);
    }

    receive(_d: Uint8Array): void { }
    wantWrite(): boolean { return false; }
    flush(): Uint8Array | null { return null; }
    createStream(): ProtocolStream { return new H1Stream(this, true); }
    on(events: Partial<ProtocolConnectionEvents>): void { Object.assign(this.events, events); }
    goaway(): void { this.close(); }
    close(): void {
        if (this._closed) return;
        this._closed = true;
        this.response?.fail(this.transportError ?? this.peerClosedError());
        this.responseReadCleanup?.();
        this.requestInProgress = false;
        // A local close presents as peer EOF to body waiters.
        if (this.requestBody && !this.requestBody.ended) this.failBody(this.transportError ?? this.peerClosedError());
        this.socket.close();
        this.events.onClose?.();
        const listeners = [...this.terminalCloseListeners];
        this.terminalCloseListeners.clear();
        for (const listener of listeners) listener();
    }
    destroy(): void { this.close(); }
    /** Last request on this connection: the response must carry Connection: close. */
    disableKeepAlive(): void {
        this.forceClose = true;
        this.keepAlive = false;
        if (this.response) this.response.keepAlive = false;
    }
    markUpgraded(): void {
        this.response?.detach();
        this.responseReadCleanup?.();
        if (this.pendingInput) {
            this.upgradeLeftover = this.upgradeLeftover
                ? mergeChunks([this.upgradeLeftover, this.pendingInput])
                : this.pendingInput;
            this.pendingInput = null;
        }
        this._upgraded = true;
        this.keepAlive = false;
    }
    get isUpgraded(): boolean { return this._upgraded; }
    takeUpgradeLeftover(): Uint8Array | null { const v = this.upgradeLeftover; this.upgradeLeftover = null; return v; }
    async readRequest(): Promise<RawRequest> { return { method: this.method, url: this.url, httpVersion: this.requestHttpVersion, headers: this.reqHeaders, body: null }; }
}

/* ------------------------------------------------------------------ */
/* H1 Client Connection                                               */
/* ------------------------------------------------------------------ */

class H1ClientConnection implements ProtocolConnection {
    readonly version = HttpVersion.HTTP11;
    readonly secure: boolean;
    private socket: TcpSocket;
    private parser: HttpResponseParser | null = null;
    /** Bytes after a completed response, retained for the next pipelined read. */
    private pendingInput: Uint8Array | null = null;
    /** HTTP/1.x request/response exchanges are serialized on one connection. */
    private requestQueue: Promise<void> = Promise.resolve();
    private activeRequest: H1ClientRequest | null = null;
    private events: ProtocolConnectionEvents = { onstream: null, onError: null, onClose: null, onGoaway: null, onSettings: null };

    constructor(socket: TcpSocket, secure: boolean) { this.socket = socket; this.secure = secure; }

    async sendRequest(req: HttpRequestBuilder): Promise<RawResponse> {
        return this.enqueue(() => this.sendRequestLocked(req));
    }
    private async sendRequestLocked(req: HttpRequestBuilder): Promise<RawResponse> {
        await this.socket.write(req.build());
        this.parser = new HttpResponseParser();
        return this.driveParser(this.parser);
    }

    private enqueue<T>(operation: () => Promise<T>): Promise<T> {
        const run = this.requestQueue.then(operation);
        // Keeps the queue usable after a failure; the caller still gets the rejection.
        this.requestQueue = run.then(() => undefined, () => undefined);
        return run;
    }

    private async reserveRequest(): Promise<() => void> {
        const previous = this.requestQueue;
        let release!: () => void;
        this.requestQueue = new Promise<void>(resolve => { release = resolve; });
        await previous;
        return release;
    }

    async beginRequest(req: RawRequest): Promise<H1ClientRequest> {
        const prepared = prepareH1Request(req);
        const release = await this.reserveRequest();
        try {
            await this.socket.write(prepared.head);
            let request!: H1ClientRequest;
            request = new H1ClientRequest(this, prepared, () => {
                if (this.activeRequest === request) this.activeRequest = null;
                release();
            });
            this.activeRequest = request;
            // A bodyless request ends immediately (H2 END_STREAM); with explicit chunked this emits the 0-chunk.
            if (!prepared.hasBody) await request.end();
            return request;
        } catch (err) {
            release();
            this.close();
            throw err;
        }
    }

    async sendRawRequest(req: RawRequest): Promise<RawResponse> {
        const request = await this.beginRequest(req);
        try {
            if (req.body) {
                for (;;) {
                    const chunk = await req.body();
                    if (chunk === null) break;
                    await request.writeData(chunk);
                }
            }
            if (!request.isEnded) await request.end();
            return await request.readResponse();
        } catch (err) {
            request.abort();
            throw err;
        }
    }

    async writeRequestBytes(data: Uint8Array): Promise<void> {
        await this.socket.write(data);
    }
    receive(_d: Uint8Array): void { }
    wantWrite(): boolean { return false; }
    flush(): Uint8Array | null { return null; }
    createStream(): ProtocolStream { return new H1Stream(this, false); }
    on(events: Partial<ProtocolConnectionEvents>): void { Object.assign(this.events, events); }
    goaway(): void { this.close(); }
    close(): void {
        this.socket.close();
        const active = this.activeRequest;
        this.activeRequest = null;
        active?.connectionClosed();
    }
    destroy(): void { this.close(); }
    async readResponse(): Promise<RawResponse> {
        if (!this.parser || this.parser.isCompleted) this.parser = new HttpResponseParser();
        return this.driveParser(this.parser);
    }

    /** EOF before completion is an error: a partial body must not look like a successful short response (Node: ECONNRESET). */
    private async driveParser(parser: HttpResponseParser): Promise<RawResponse> {
        let status = 0; const headers: Array<[string, string]> = []; const chunks: Uint8Array[] = [];
        parser.onHeadersComplete = (code, hdrs) => { status = code; headers.push(...hdrs); };
        parser.onData = (chunk) => chunks.push(chunk);
        while (!parser.isCompleted) {
            let d = this.pendingInput;
            this.pendingInput = null;
            if (d === null) d = await this.socket.read();
            if (!d) {
                parser.finishOnEof();
                if (parser.isCompleted) break;
                throw error.Error(error.errno.ECONNRESET);
            }
            const result = parser.feed(d);
            if (result) {
                const consumed = result.bytesConsumed;
                if (consumed < d.byteLength) {
                    this.pendingInput = d.subarray(consumed);
                }
            }
        }
        return { status, statusText: strstatus(status), headers, body: mergeChunks(chunks) };
    }
    async writeRequest(data: Uint8Array): Promise<void> { await this.socket.write(data); }
}

/* ------------------------------------------------------------------ */
/* H1 Protocol                                                        */
/* ------------------------------------------------------------------ */

class H1Client implements ProtocolClient {
    readonly version = HttpVersion.HTTP11;
    async connect(socket: TcpSocket, _c: ProtocolClientConfig): Promise<ProtocolConnection> { return new H1ClientConnection(socket, _c.secure); }
    async request(conn: ProtocolConnection, req: RawRequest): Promise<RawResponse> {
        if (!(conn instanceof H1ClientConnection)) {
            throw new TypeError('HTTP/1.x request requires H1ClientConnection');
        }
        return conn.sendRawRequest(req);
    }
}

class H1Server implements ProtocolServer {
    readonly version = HttpVersion.HTTP11;
    async accept(socket: TcpSocket, config: ProtocolServerConfig): Promise<ProtocolConnection> {
        return new H1ServerConnection(socket, config.secure, config.keepAliveTimeout, config.maxHeadersCount, config.maxHeaderSize);
    }
    negotiate(alpn?: string): HttpVersion | null { return (!alpn || alpn === ALPN.HTTP11 || alpn === ALPN.HTTP10) ? HttpVersion.HTTP11 : null; }
}

export const h1 = { version: HttpVersion.HTTP11, client: new H1Client(), server: new H1Server() } as const;

/* ------------------------------------------------------------------ */
/* Helpers                                                            */
/* ------------------------------------------------------------------ */

function mergeChunks(chunks: Uint8Array[]): Uint8Array {
    if (chunks.length === 0) return new Uint8Array(0);
    const first = chunks[0];
    if (chunks.length === 1 && first !== undefined) return first;
    const total = chunks.reduce((s, c) => s + c.length, 0);
    const merged = new Uint8Array(total); let off = 0;
    for (const c of chunks) { merged.set(c, off); off += c.length; }
    return merged;
}

const HTTP_METHODS = ["DELETE", "GET", "HEAD", "POST", "PUT", "CONNECT", "OPTIONS", "TRACE", "COPY", "LOCK", "MKCOL", "MOVE", "PROPFIND", "PROPPATCH", "SEARCH", "UNLOCK", "BIND", "REBIND", "UNBIND", "ACL", "REPORT", "MKACTIVITY", "CHECKOUT", "MERGE", "MSEARCH", "NOTIFY", "SUBSCRIBE", "UNSUBSCRIBE", "PATCH", "PURGE", "MKCALENDAR", "LINK", "UNLINK"] as const;
const STATUS_TEXT_MAP: Record<number, string> = { 100: 'Continue', 101: 'Switching Protocols', 200: 'OK', 201: 'Created', 204: 'No Content', 301: 'Moved Permanently', 302: 'Found', 304: 'Not Modified', 400: 'Bad Request', 401: 'Unauthorized', 403: 'Forbidden', 404: 'Not Found', 500: 'Internal Server Error', 502: 'Bad Gateway', 503: 'Service Unavailable' };
function strstatus(code: number): string { return STATUS_TEXT_MAP[code] ?? `Status ${code}`; }
