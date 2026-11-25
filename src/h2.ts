/** HTTP/2 adapter over nghttp2 + TcpSocket. Framing/truncation rules: see docs/h2-notes.md. */

import { TcpSocket } from './socket';
import {
    type ProtocolClient,
    type ProtocolServer,
    type ProtocolConnection,
    type ProtocolStream,
    type RawRequest,
    type RawResponse,
    type ProtocolClientConfig,
    type ProtocolServerConfig,
    type ProtocolConnectionEvents,
    type RawHeaders,
    HttpVersion,
    ALPN,
} from './protocol';
import { requireH2, type H2Session, type H2Header, type H2Settings, type H2Module } from './h2-native';

type Uint8Array = globalThis.Uint8Array<ArrayBufferLike>;

const END_STREAM = 0x1;
const EMPTY = new globalThis.Uint8Array(0);

// nghttp2 refills flow-control windows by itself (no no_auto_window_update), so this cap + RST is the only upload bound.
const MAX_BUFFERED_BODY_BYTES = 16 * 1024 * 1024;

/** SETTINGS_MAX_HEADER_LIST_SIZE default, matching Node's http2 (64 KiB). */
const DEFAULT_MAX_HEADER_LIST_SIZE = 65535;

function ownedBytes(bytes: Uint8Array): globalThis.Uint8Array<ArrayBuffer> {
    const out = new globalThis.Uint8Array(bytes.byteLength);
    out.set(bytes);
    return out;
}

function headerMap(headers: H2Header[]): Map<string, string> {
    const m = new Map<string, string>();
    for (const [n, v] of headers) m.set(n.toLowerCase(), v);
    return m;
}

function pick(headers: H2Header[], name: string): string | undefined {
    const lower = name.toLowerCase();
    for (const [n, v] of headers) {
        if (n.toLowerCase() === lower) return v;
    }
    return undefined;
}

function isInformational(headers: H2Header[]): boolean {
    const status = Number(pick(headers, ':status') ?? 0);
    return status >= 100 && status < 200 && status !== 101;
}

function toRawHeaders(headers: H2Header[]): RawHeaders {
    return headers.map(([n, v]) => [n, v]);
}

function mergeChunks(chunks: Uint8Array[]): Uint8Array | null {
    if (chunks.length === 0) return null;
    if (chunks.length === 1) return chunks[0]!;
    let n = 0;
    for (const c of chunks) n += c.byteLength;
    const out = new Uint8Array(n);
    let off = 0;
    for (const c of chunks) {
        out.set(c, off);
        off += c.byteLength;
    }
    return out;
}

function isRawRequest(data: RawRequest | RawResponse): data is RawRequest {
    return 'method' in data && typeof data.method === 'string';
}

/* ── per-stream state ─────────────────────────────────────────── */

export class H2Stream implements ProtocolStream {
    readonly id: number;
    private readonly conn: H2Connection;
    private readonly isServer: boolean;
    private headers: H2Header[] | null = null;
    private chunks: Uint8Array[] = [];
    private bodyCursor = 0;
    /** Bytes sitting in `chunks` that the application has not taken yet. */
    private buffered = 0;
    private ended = false;
    /** Only a real END_STREAM sets this (`ended` is also set by close/error), so truncation is detectable. */
    private endStreamSeen = false;
    /** We closed/aborted this stream, so a code-0 close is not the peer truncating a body. */
    private locallyEnded = false;
    private closed = false;
    private finalHeadSent = false;
    private outputEnded = false;
    private outputSerialized = false;
    private outputSent = false;
    private outputWaiter: PromiseWithResolvers<void> | null = null;
    private bodyCancelled = false;
    private closeNotified = false;
    private messageWaiters: Array<{
        resolve: (v: RawRequest | RawResponse) => void;
        reject: (e: Error) => void;
    }> = [];
    private headerWaiters: Array<(headers: H2Header[], ended: boolean) => void> = [];
    private closeWaiters: Array<() => void> = [];
    private dataWaiters: Array<() => void> = [];
    private bodyOnce: Uint8Array | null | undefined;
    private trailers: H2Header[][] = [];
    private streamError: Error | null = null;
    private errorListeners: Array<(error: Error) => void> = [];

    constructor(conn: H2Connection, id: number, isServer: boolean) {
        this.conn = conn;
        this.id = id;
        this.isServer = isServer;
    }

    acceptHeaders(headers: H2Header[], flags: number): void {
        // 1xx is not the final response; skip it so the later 200/204 is still delivered.
        if (!this.isServer && isInformational(headers)) return;
        this.headers = headers;
        if (flags & END_STREAM) { this.ended = true; this.endStreamSeen = true; }
        const cbs = this.headerWaiters.splice(0);
        for (const cb of cbs) cb(headers, this.ended);
        this.tryResolveMessage();
    }

    acceptData(chunk: Uint8Array, endStream: boolean): void {
        // Already failed/closed: drop, or a peer ignoring our RST refills to the cap and trips it again, forever.
        if (this.streamError || this.closed || this.ended) return;
        if (chunk.byteLength > 0 && !this.bodyCancelled) {
            this.chunks.push(chunk);
            this.buffered += chunk.byteLength;
            // Server only: the client merges the whole response, so capping it would cap download size.
            if (this.isServer && this.buffered > MAX_BUFFERED_BODY_BYTES) {
                // The window refills itself, so killing the stream is the only way to stop the flood.
                this.discardBuffer();
                const error = Object.assign(
                    new Error(
                        `HTTP/2 stream ${this.id} buffered body exceeds ${MAX_BUFFERED_BODY_BYTES} bytes`,
                    ),
                    { code: 'ERR_HTTP2_STREAM_ERROR' },
                );
                this.locallyEnded = true;
                try {
                    this.finish(error);
                } finally {
                    this.conn.resetStream(this.id, 'FLOW_CONTROL_ERROR');
                }
                return;
            }
        }
        if (endStream) { this.ended = true; this.endStreamSeen = true; }
        this.wakeData();
        this.tryResolveMessage();
    }

    /** Release every retained chunk; the stream is being failed, nobody will read them. */
    private discardBuffer(): void {
        this.chunks = [];
        this.bodyCursor = 0;
        this.buffered = 0;
    }

    cancelBody(): void {
        this.bodyCancelled = true;
        this.discardBuffer();
        this.wakeData();
        this.finishCancelledInput();
    }

    private finishCancelledInput(): void {
        // A reset before the response's last frame would discard pending DATA.
        if (this.bodyCancelled && this.outputSerialized && !this.endStreamSeen && !this.closed) {
            this.locallyEnded = true;
            this.conn.session.reset(this.id, 0);
        }
    }

    acceptLocalEnd(written: Promise<void>): void {
        this.outputSerialized = true;
        void written.then(() => {
            if (this.streamError) return;
            this.outputSent = true;
            const waiter = this.outputWaiter;
            this.outputWaiter = null;
            waiter?.resolve();
            if (this.closed) this.notifyClose();
        }, error => this.acceptConnectionError(error instanceof Error ? error : new Error(String(error))));
        this.finishCancelledInput();
    }

    waitForLocalEnd(): Promise<void> {
        if (this.outputSent) return Promise.resolve();
        if (this.streamError) return Promise.reject(this.streamError);
        if (this.closed && !this.outputSerialized) return Promise.reject(Object.assign(
            new Error('HTTP/2 stream already closed'), { code: 'ECONNRESET' },
        ));
        return (this.outputWaiter ??= Promise.withResolvers<void>()).promise;
    }

    acceptTrailers(headers: H2Header[], flags: number): void {
        // With no final headers yet this is the response head, not a trailer block.
        if (!this.isServer && this.headers === null) {
            this.acceptHeaders(headers, flags);
            return;
        }
        if (!this.isServer && isInformational(headers)) return;
        this.trailers.push(headers);
        if (flags & END_STREAM) { this.ended = true; this.endStreamSeen = true; }
        this.wakeData();
        this.tryResolveMessage();
    }

    acceptEnd(): void {
        // Empty DATA with END_STREAM: nghttp2 never calls ondata for it, only onframe.
        this.endStreamSeen = true;
        if (this.ended) return;
        this.ended = true;
        this.wakeData();
        this.tryResolveMessage();
    }

    acceptClose(errorCode: number): void {
        let error: Error | undefined;
        if (errorCode !== 0) {
            error = Object.assign(
                new Error(`HTTP/2 stream closed with error code ${errorCode}`),
                { code: 'ERR_HTTP2_STREAM_ERROR', errno: errorCode },
            );
        } else if (!this.endStreamSeen && !this.locallyEnded && (this.headers !== null || !this.isServer)) {
            // Closed without END_STREAM: RST_STREAM(0) mid-body must not read as a clean finish.
            error = Object.assign(
                new Error(
                    `HTTP/2 stream ${this.id} closed without END_STREAM: request body truncated`,
                ),
                { code: 'ECONNRESET' },
            );
        }
        this.finish(error);
    }

    acceptConnectionError(error: Error): void {
        this.finish(error);
    }

    private finish(error?: Error): void {
        this.streamError ??= error ?? null;
        this.closed = true;
        this.ended = true;
        if (this.streamError) this.headerWaiters = [];
        if (this.streamError || !this.outputSerialized) this.rejectPendingOutput();
        this.wakeData();
        this.tryResolveMessage();
        try {
            if (this.streamError) {
                const listeners = this.errorListeners.splice(0);
                for (const listener of listeners) listener(this.streamError);
            }
        } finally {
            if (this.streamError || !this.outputSerialized || this.outputSent) this.notifyClose();
        }
    }

    private notifyClose(): void {
        if (this.closeNotified) return;
        this.closeNotified = true;
        const waiters = this.closeWaiters.splice(0);
        for (const waiter of waiters) waiter();
    }

    private rejectPendingOutput(): void {
        const waiter = this.outputWaiter;
        this.outputWaiter = null;
        waiter?.reject(this.streamError ?? Object.assign(
            new Error('HTTP/2 stream closed before output completed'), { code: 'ECONNRESET' },
        ));
    }

    private wakeData(): void {
        const w = this.dataWaiters.splice(0);
        for (const fn of w) fn();
    }

    private tryResolveMessage(): void {
        if (this.streamError) {
            const waiters = this.messageWaiters.splice(0);
            for (const waiter of waiters) waiter.reject(this.streamError);
            return;
        }
        if (!this.headers || (!this.ended && !this.closed)) return;
        if (this.messageWaiters.length === 0) return;
        const msg = this.buildMessage();
        const waiters = this.messageWaiters.splice(0);
        for (const w of waiters) w.resolve(msg);
    }

    private buildMessage(): RawRequest | RawResponse {
        const headers = this.headers ?? [];
        const body = mergeChunks(this.chunks);
        if (this.isServer) {
            let delivered = false;
            return {
                method: pick(headers, ':method') ?? 'GET',
                url: pick(headers, ':path') ?? '/',
                headers: toRawHeaders(headers.filter(([n]) => !n.startsWith(':'))),
                body: body
                    ? async () => {
                          if (delivered) return null;
                          delivered = true;
                          return body;
                      }
                    : null,
                httpVersion: '2.0',
            };
        }
        return {
            status: Number(pick(headers, ':status') ?? '0'),
            statusText: '',
            headers: toRawHeaders(headers.filter(([n]) => !n.startsWith(':'))),
            body,
        };
    }

    async readMessage(): Promise<RawRequest | RawResponse> {
        if (this.streamError) throw this.streamError;
        if (this.headers && (this.ended || this.closed)) return this.buildMessage();
        return new Promise((resolve, reject) => {
            this.messageWaiters.push({ resolve, reject });
        });
    }

    whenHeaders(cb: (headers: H2Header[], ended: boolean) => void): void {
        if (this.headers) {
            cb(this.headers, this.ended);
            return;
        }
        if (this.streamError || this.closed) return;
        this.headerWaiters.push(cb);
    }

    whenClosed(cb: () => void): () => void {
        if (this.closeNotified) {
            cb();
            return () => {};
        }
        this.closeWaiters.push(cb);
        return () => {
            const index = this.closeWaiters.indexOf(cb);
            if (index !== -1) this.closeWaiters.splice(index, 1);
        };
    }

    whenError(cb: (error: Error) => void): void {
        if (this.streamError) {
            cb(this.streamError);
            return;
        }
        this.errorListeners.push(cb);
    }

    async *bodyChunks(): AsyncGenerator<Uint8Array> {
        for (;;) {
            while (this.bodyCursor < this.chunks.length) {
                const chunk = this.chunks[this.bodyCursor]!;
                // Release the reference as it leaves so a large upload is not retained whole.
                this.chunks[this.bodyCursor] = EMPTY;
                this.bodyCursor++;
                // Nulling frees the payload, not the slot; splice the consumed prefix at the
                // midpoint so `chunks` stays O(outstanding) rather than O(frames).
                if (this.bodyCursor >= 32 && this.bodyCursor * 2 >= this.chunks.length) {
                    this.chunks.splice(0, this.bodyCursor);
                    this.bodyCursor = 0;
                }
                this.buffered -= chunk.byteLength;
                if (this.buffered < 0) this.buffered = 0;
                yield chunk;
            }
            if (this.bodyCursor > 0 && this.bodyCursor === this.chunks.length) {
                this.chunks.length = 0;
                this.bodyCursor = 0;
            }
            if (this.streamError) throw this.streamError;
            if (this.ended || this.closed || this.bodyCancelled) return;
            await new Promise<void>(r => this.dataWaiters.push(r));
        }
    }

    takeBody(): Uint8Array | null {
        if (this.bodyOnce !== undefined) return this.bodyOnce;
        this.bodyOnce = mergeChunks(this.chunks);
        this.discardBuffer();
        return this.bodyOnce;
    }

    get remoteEnded(): boolean {
        return this.ended || this.closed;
    }

    get localEnded(): boolean {
        return this.outputEnded;
    }

    get localComplete(): boolean {
        return this.outputSent;
    }

    get headerList(): H2Header[] | null {
        return this.headers;
    }

    get trailerList(): H2Header[][] {
        return this.trailers;
    }

    async writeHead(data: RawRequest | RawResponse): Promise<void> {
        if (this.closed || this.outputEnded) throw new Error('HTTP/2 headers already sent');
        const sess = this.conn.session;
        if (isRawRequest(data)) {
            // outputEnded is not set for a request with a body, so it cannot guard duplicates.
            if (this.finalHeadSent) throw new Error('HTTP/2 headers already sent');
            const headers: H2Header[] = [
                [':method', data.method],
                [':path', data.url],
                [':scheme', this.conn.secure ? 'https' : 'http'],
                ...data.headers.filter(([n]) => !n.startsWith(':')),
            ];
            // client stream already created via request(); this path is for createStream + writeHead
            const end = !data.body;
            sess.respond(this.id, headers, end);
            this.finalHeadSent = true;
            if (end) this.outputEnded = true;
        } else {
            const headers: H2Header[] = [
                [':status', String(data.status)],
                ...data.headers,
            ];
            const informational = data.status >= 100 && data.status < 200;
            if (!informational && this.finalHeadSent) throw new Error('HTTP/2 headers already sent');
            const end = data.body === null || data.body.byteLength === 0;
            sess.respond(this.id, headers, informational ? false : end);
            if (informational) return;
            this.finalHeadSent = true;
            if (data.body && data.body.byteLength > 0) {
                sess.write(this.id, data.body, true);
            }
            if (end || data.body && data.body.byteLength > 0) this.outputEnded = true;
        }
    }

    async writeData(data: Uint8Array): Promise<void> {
        if (this.closed || this.outputEnded) throw new Error('HTTP/2 stream already ended');
        if (!this.finalHeadSent) throw new Error('HTTP/2 final headers must be sent before DATA');
        this.conn.session.write(this.id, data, false);
    }

    async end(data?: Uint8Array): Promise<void> {
        if (this.closed || this.outputEnded) throw new Error('HTTP/2 stream already ended');
        if (data && data.byteLength > 0) {
            if (!this.finalHeadSent && this.isServer) {
                this.conn.session.respond(this.id, [[':status', '200']], false);
                this.finalHeadSent = true;
            }
            this.conn.session.write(this.id, data, true);
            this.outputEnded = true;
        } else if (!this.finalHeadSent && this.isServer) {
            this.conn.session.respond(this.id, [[':status', '200']], true);
            this.finalHeadSent = true;
            this.outputEnded = true;
        } else {
            this.conn.session.write(this.id, new Uint8Array(0), true);
            this.outputEnded = true;
        }
    }

    /** Server: respond with headers (+ optional body end). */
    respond(headers: H2Header[], endStream = false): void {
        if (this.closed || this.outputEnded) throw new Error('HTTP/2 headers already sent');
        const status = Number(headers.find(([name]) => name === ':status')?.[1] ?? 0);
        const informational = status >= 100 && status < 200;
        if (!informational && this.finalHeadSent) throw new Error('HTTP/2 headers already sent');
        this.conn.session.respond(this.id, headers, informational ? false : endStream);
        if (!informational) {
            this.finalHeadSent = true;
            if (endStream) this.outputEnded = true;
        }
    }

    /** Client: headers already submitted via session.request. */
    markHeadSent(endStream: boolean): void {
        this.finalHeadSent = true;
        this.outputEnded = endStream;
    }

    sendData(data: Uint8Array, endStream = false): void {
        if (this.closed || this.outputEnded) throw new Error('HTTP/2 stream already ended');
        if (!this.finalHeadSent) throw new Error('HTTP/2 final headers must be sent before DATA');
        this.conn.session.write(this.id, data, endStream);
        if (endStream) this.outputEnded = true;
    }

    abort(code = 0): void {
        this.locallyEnded = true;
        this.outputEnded = true;
        this.conn.session.reset(this.id, code);
    }

    close(): void {
        this.locallyEnded = true;
        this.outputEnded = true;
        if (!this.closed) this.conn.session.reset(this.id, 0);
    }
}

/* ── connection ───────────────────────────────────────────────── */

export class H2Connection implements ProtocolConnection {
    readonly version = HttpVersion.HTTP2;
    readonly secure: boolean;
    readonly session: H2Session;
    private readonly socket: TcpSocket;
    private readonly isServer: boolean;
    private readonly dataFrameType: number;
    private readonly headersFrameType: number;
    private readonly streams = new Map<number, H2Stream>();
    private readonly pendingOutputs = new Set<H2Stream>();
    private writeTail: Promise<void> = Promise.resolve();
    private writeError: Error | null = null;
    private events: ProtocolConnectionEvents = {
        onstream: null,
        onError: null,
        onClose: null,
        onGoaway: null,
        onSettings: null,
    };
    private _closed = false;
    private draining = false;
    private drainPending = false;
    /** Node-level stream open hook (server). */
    onStreamOpen: ((stream: H2Stream) => void) | null = null;
    /** Client: response headers for a stream. */
    onClientHeaders: ((stream: H2Stream, headers: H2Header[], ended: boolean) => void) | null = null;

    constructor(socket: TcpSocket, isServer: boolean, secure: boolean, settings?: H2Settings) {
        this.socket = socket;
        this.isServer = isServer;
        this.secure = secure;
        const h2 = requireH2();
        this.dataFrameType = h2.constants.DATA;
        this.headersFrameType = h2.constants.HEADERS;
        this.session = new h2.Session(isServer, settings);
        this.wireSession();
        this.wireSocket();
    }

    private wireSession(): void {
        const sess = this.session;
        // onsend must be set first: the C session queues preface/SETTINGS until then.
        sess.onsend = (chunk: Uint8Array) => {
            const bytes = ownedBytes(chunk);
            this.writeTail = this.writeTail.then(() => this.socket.write(bytes));
            void this.writeTail.catch(e => {
                if (this.writeError) return;
                this.writeError = e instanceof Error ? e : new Error(String(e));
                if (this._closed) return;
                this.destroy(this.writeError);
            });
        };
        sess.onstream = (streamId: number, headers: H2Header[], flags: number) => {
            let stream = this.streams.get(streamId);
            if (!stream) {
                stream = new H2Stream(this, streamId, this.isServer);
                this.streams.set(streamId, stream);
                if (this.isServer) {
                    this.events.onstream?.(stream);
                    this.onStreamOpen?.(stream);
                }
            }
            stream.acceptHeaders(headers, flags);
            if (!this.isServer && !isInformational(headers)) {
                this.onClientHeaders?.(stream, headers, !!(flags & END_STREAM));
            }
        };
        sess.ondata = (streamId: number, chunk: Uint8Array, endStream: boolean) => {
            this.streams.get(streamId)?.acceptData(chunk, endStream);
        };
        sess.onheaders = (streamId: number, headers: H2Header[], flags: number) => {
            const stream = this.streams.get(streamId);
            if (!stream) return;
            const hadHeaders = stream.headerList !== null;
            stream.acceptTrailers(headers, flags);
            if (!this.isServer && !hadHeaders && stream.headerList !== null && !isInformational(headers)) {
                this.onClientHeaders?.(stream, headers, !!(flags & END_STREAM));
            }
        };
        // nghttp2 never calls ondata for an empty DATA frame; watch the frame so EOF still arrives.
        sess.onframe = (frameType: number, streamId: number, flags: number) => {
            if (frameType !== this.dataFrameType || !(flags & END_STREAM)) return;
            this.streams.get(streamId)?.acceptEnd();
        };
        sess.onframesent = (frameType: number, streamId: number, flags: number) => {
            if ((frameType === this.dataFrameType || frameType === this.headersFrameType)
                && (flags & END_STREAM)) {
                const stream = this.streams.get(streamId);
                if (!stream) return;
                this.pendingOutputs.add(stream);
                stream.acceptLocalEnd(this.writeTail);
                void this.writeTail.then(() => this.pendingOutputs.delete(stream), () => this.pendingOutputs.delete(stream));
            }
        };
        sess.onclose = (streamId: number, errorCode: number) => {
            const stream = this.streams.get(streamId);
            this.streams.delete(streamId);
            try {
                stream?.acceptClose(errorCode);
            } finally {
                this.finishDrain();
            }
        };
        sess.ongoaway = () => {
            this.events.onGoaway?.();
        };
        sess.onsettings = (isAck: boolean) => {
            if (isAck) this.events.onSettings?.();
        };
        sess.onerror = (_code: number, message: string) => {
            this.events.onError?.(new Error(message || 'HTTP/2 error'));
        };
    }

    private wireSocket(): void {
        this.socket.onReadable(
            data => {
                if (data === null) {
                    this.destroy();
                    return;
                }
                try {
                    this.session.receive(data);
                } catch (e) {
                    this.destroy(e instanceof Error ? e : new Error(String(e)));
                }
            },
            err => this.destroy(err),
        );
    }

    /** Client: open a request stream. */
    request(headers: H2Header[], endStream = false): H2Stream {
        // request() flushes synchronously, so register before its frame callbacks.
        const id = this.session.nextStreamId;
        const stream = new H2Stream(this, id, false);
        stream.markHeadSent(endStream);
        this.streams.set(id, stream);
        try {
            this.session.request(headers, endStream);
        } catch (error) {
            this.streams.delete(id);
            throw error;
        }
        return stream;
    }

    getStream(id: number): H2Stream | undefined {
        return this.streams.get(id);
    }

    receive(data: Uint8Array): void {
        this.session.receive(data);
    }

    wantWrite(): boolean {
        return this.session.wantWrite;
    }

    flush(): Uint8Array | null {
        return null;
    }

    createStream(): ProtocolStream {
        throw new Error('HTTP/2 client streams are created via request()');
    }

    on(events: Partial<ProtocolConnectionEvents>): void {
        Object.assign(this.events, events);
    }

    goaway(): void {
        try {
            this.session.goaway(0);
        } catch {
            //
        }
    }

    /** Stop new streams and close once existing streams have ended. */
    beginDrain(): void {
        if (this._closed) return;
        this.draining = true;
        this.goaway();
        this.finishDrain();
    }

    private finishDrain(): void {
        if (!this.draining || this._closed || this.streams.size !== 0 || this.drainPending) return;
        this.drainPending = true;
        // Leave native callbacks before capturing the tail: they may queue RST/GOAWAY.
        void Promise.resolve().then(async () => {
            for (;;) {
                const tail = this.writeTail;
                await tail;
                if (tail === this.writeTail) break;
            }
            if (!this._closed && this.streams.size === 0) this.close();
        }).catch(() => this.destroy()).finally(() => { this.drainPending = false; });
    }

    /**
     * RST_STREAM with a named RFC 9113 error code (falls back to the RFC wire value).
     */
    resetStream(streamId: number, code: 'FLOW_CONTROL_ERROR' | 'ENHANCE_YOUR_CALM' | 'CANCEL'): void {
        const fallback = { FLOW_CONTROL_ERROR: 0x3, ENHANCE_YOUR_CALM: 0xb, CANCEL: 0x8 };
        let errorCode = fallback[code];
        try {
            const known = requireH2().constants[code];
            if (typeof known === 'number') errorCode = known;
        } catch {
            /* extension unavailable; use the RFC value */
        }
        try {
            this.session.reset(streamId, errorCode);
        } catch {
            /* session already destroyed */
        }
    }

    close(): void {
        if (this._closed) return;
        if (!this.draining) {
            try {
                this.session.goaway(0);
            } catch {
                //
            }
        }
        this.destroy();
    }

    destroy(error?: Error): void {
        if (this._closed) return;
        this._closed = true;
        const fault = error ?? this.writeError ?? Object.assign(new Error('HTTP/2 connection terminated'), { code: 'ECONNRESET' });
        const streams = new Set([...this.streams.values(), ...this.pendingOutputs]);
        this.pendingOutputs.clear();
        this.streams.clear();
        const failures: unknown[] = [];
        try {
            this.session.destroy();
        } catch (failure) {
            failures.push(failure);
        }
        for (const stream of streams) {
            try {
                stream.acceptConnectionError(fault);
            } catch (failure) {
                failures.push(failure);
            }
        }
        try {
            this.socket.close();
        } finally {
            try {
                if (error && !TcpSocket.isDisconnectError(error)) this.events.onError?.(error);
            } finally {
                this.events.onClose?.();
            }
        }
        if (failures.length) throw failures[0];
    }
}

/* ── protocol module ──────────────────────────────────────────── */

class H2Client implements ProtocolClient {
    readonly version = HttpVersion.HTTP2;

    async connect(socket: TcpSocket, c: ProtocolClientConfig): Promise<ProtocolConnection> {
        requireH2();
        return new H2Connection(socket, false, c.secure, {
            maxConcurrentStreams: c.maxConcurrentStreams,
            initialWindowSize: c.initialWindowSize,
            // Without this setting nghttp2 enforces no bound on a decoded header block.
            maxHeaderListSize: DEFAULT_MAX_HEADER_LIST_SIZE,
        });
    }

    async request(conn: ProtocolConnection, req: RawRequest): Promise<RawResponse> {
        if (!(conn instanceof H2Connection)) {
            throw new TypeError('HTTP/2 request requires H2Connection');
        }
        const authority = req.headers.find(([name]) => name.toLowerCase() === 'host')?.[1];
        const headers: H2Header[] = [
            [':method', req.method],
            [':path', req.url],
            [':scheme', conn.secure ? 'https' : 'http'],
            ...(authority ? [[':authority', authority] as H2Header] : []),
            ...req.headers.filter(([n]) => !n.startsWith(':')),
        ];
        const stream = conn.request(headers, req.body === null);
        if (req.body) {
            try {
                for (;;) {
                    const chunk = await req.body();
                    if (chunk === null) break;
                    if (chunk.byteLength > 0) stream.sendData(chunk, false);
                }
                stream.sendData(new Uint8Array(0), true);
            } catch (error) {
                stream.abort();
                throw error;
            }
        }
        const msg = await stream.readMessage();
        if (isRawRequest(msg)) throw new Error('unexpected request on client stream');
        return msg;
    }
}

class H2Server implements ProtocolServer {
    readonly version = HttpVersion.HTTP2;

    async accept(socket: TcpSocket, config: ProtocolServerConfig): Promise<ProtocolConnection> {
        requireH2();
        return new H2Connection(socket, true, config.secure, {
            maxConcurrentStreams: config.maxConcurrentStreams,
            // Node's http2 default, not the H1 maxHeaderSize (16 KiB), which would reject blocks Node accepts.
            maxHeaderListSize: DEFAULT_MAX_HEADER_LIST_SIZE,
        });
    }

    negotiate(alpn?: string): HttpVersion | null {
        if (alpn === ALPN.HTTP2 || alpn === ALPN.HTTP2C) return HttpVersion.HTTP2;
        // cleartext prior-knowledge: no ALPN
        if (!alpn) return HttpVersion.HTTP2;
        return null;
    }
}

export const h2: {
    version: HttpVersion;
    client: ProtocolClient;
    server: ProtocolServer;
    Connection: typeof H2Connection;
    Stream: typeof H2Stream;
    requireH2: typeof requireH2;
} = {
    version: HttpVersion.HTTP2,
    client: new H2Client(),
    server: new H2Server(),
    Connection: H2Connection,
    Stream: H2Stream,
    requireH2,
};

export type { H2Module, H2Header, H2Settings };
