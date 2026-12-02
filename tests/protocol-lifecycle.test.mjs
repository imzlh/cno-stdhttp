// @cno-host: false
import assert from 'node:assert/strict';
import common from 'node:_http_common';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';
import { transformSync } from 'esbuild';

const engine = {
    encodeString: text => new TextEncoder().encode(text),
    decodeString: bytes => new TextDecoder().decode(bytes),
};
const algorithm = {
    bytesConcat(chunks) {
        const length = chunks.reduce((total, chunk) => total + chunk.byteLength, 0);
        const bytes = new Uint8Array(length);
        let offset = 0;
        for (const chunk of chunks) {
            bytes.set(chunk, offset);
            offset += chunk.byteLength;
        }
        return bytes;
    },
};

class Parser {
    state = { method: 0, httpMajor: 1, httpMinor: 1, status: 0, upgrade: false };

    constructor(type) {
        this.type = type;
        this.reset();
    }

    reset() {
        this.native?.close();
        this.paused = false;
        this.native = new common.HTTPParser();
        this.native.initialize(this.type === common.HTTPParser.RESPONSE ? common.HTTPParser.RESPONSE : common.HTTPParser.REQUEST, {});
        this.native[common.HTTPParser.kOnHeadersComplete] = (major, minor, headers, method, url, status, reason, upgrade) => {
            Object.assign(this.state, {
                method,
                httpMajor: major,
                httpMinor: minor,
                status: status ?? 0,
                upgrade,
            });
            if (url !== undefined) {
                const target = Buffer.from(url);
                this.onUrl?.(target, 0, target.length);
            }
            if (reason) {
                const statusText = Buffer.from(reason);
                this.onStatus?.(statusText, 0, statusText.length);
            }
            for (let index = 0; index < headers.length; index += 2) {
                const name = Buffer.from(headers[index]);
                const value = Buffer.from(headers[index + 1]);
                this.onHeaderField?.(name, 0, name.length);
                this.onHeaderValue?.(value, 0, value.length);
            }
            this.onHeadersComplete?.();
        };
        this.native[common.HTTPParser.kOnHeaders] = headers => {
            for (let index = 0; index < headers.length; index += 2) {
                const name = Buffer.from(headers[index]);
                const value = Buffer.from(headers[index + 1]);
                this.onHeaderField?.(name, 0, name.length);
                this.onHeaderValue?.(value, 0, value.length);
            }
        };
        this.native[common.HTTPParser.kOnBody] = bytes => this.onBody?.(bytes, 0, bytes.length);
        this.native[common.HTTPParser.kOnMessageComplete] = () => this.onMessageComplete?.();
    }

    execute(data) {
        const bytes = Buffer.from(data);
        for (let index = 0; index < bytes.length; index++) {
            const result = this.native.execute(bytes.subarray(index, index + 1));
            if (result instanceof Error) throw result;
            if (this.paused) return { errno: 1, name: 'HPE_PAUSED', bytesConsumed: index + 1 };
        }
        return { errno: 0, bytesConsumed: bytes.length };
    }

    pause() {
        this.paused = true;
    }
}

function loadProtocol(name, h2) {
    const modules = new Map();
    const socket = { TcpSocket: class {
        static isDisconnectError(error) {
            return ['EOF', 'ECONNRESET', 'EPIPE'].includes(error?.code);
        }
    } };
    const native = module => {
        if (module === 'engine') return engine;
        if (module === 'algorithm') return algorithm;
        if (module === 'http') return {
            Parser,
            REQUEST: 0,
            RESPONSE: common.HTTPParser.RESPONSE,
        };
        if (module === 'error') return { errno: { EOF: 'EOF' }, Error: code => Object.assign(new Error(code), { code }) };
        throw new Error(`unexpected native module: ${module}`);
    };
    function load(path) {
        if (path === './socket') return socket;
        if (path === './zlib') return {};
        if (path === './h2-native') return { requireH2: () => h2 };
        if (modules.has(path)) return modules.get(path);
        const file = path === '../utils/assert' ? '../utils/assert.ts' : `../src/${path.slice(2)}.ts`;
        const source = readFileSync(new URL(file, import.meta.url), 'utf8');
        const compiled = transformSync(source, {
            loader: 'ts', format: 'cjs', target: 'esnext', define: { 'import.meta.use': '__use' },
        }).code;
        const module = { exports: {} };
        modules.set(path, module.exports);
        vm.runInThisContext(`(function(module, exports, require, __use) {${compiled}\n})`)(module, module.exports, load, native);
        modules.set(path, module.exports);
        return module.exports;
    }
    return load(`./${name}`);
}

function h1Connection(t, packets, write) {
    const { H1ServerConnection } = loadProtocol('h1');
    const reads = [];
    const output = [];
    let closes = 0;
    const socket = {
        async read() {
            if (packets.length) return Buffer.from(packets.shift());
            const pending = Promise.withResolvers();
            reads.push(pending);
            return pending.promise;
        },
        async write(bytes) {
            await write?.(bytes);
            output.push(engine.decodeString(bytes));
        },
        onReadable() {},
        stopReading() {},
        close() {
            closes++;
            for (const pending of reads.splice(0)) pending.resolve(null);
        },
    };
    const connection = new H1ServerConnection(socket, false);
    t.after(() => { connection.close(); connection.parser.native.close(); });
    return {
        connection, output,
        push(bytes) {
            const pending = reads.shift();
            if (pending) pending.resolve(Buffer.from(bytes));
            else packets.push(bytes);
        },
        get closes() { return closes; },
    };
}

async function turns() {
    for (let count = 0; count < 40; count++) await Promise.resolve();
}

for (const framing of ['content-length', 'chunked']) {
    test(`H1 cancelled ${framing} body drains before reusing its connection`, async t => {
        const head = framing === 'content-length' ? 'Content-Length: 10' : 'Transfer-Encoding: chunked';
        const partial = framing === 'content-length' ? 'partial' : '7\r\npartial\r\n';
        const tail = framing === 'content-length' ? 'end' : '3\r\nend\r\n0\r\n\r\n';
        const state = h1Connection(t, [`POST /first HTTP/1.1\r\nHost: local\r\n${head}\r\n\r\n${partial}`]);
        let previous;
        let completed = false;
        const first = state.connection.handleRequest(async request => {
            previous = request;
            assert.ok(await request.body());
            request.cancelBody();
            assert.equal(await request.body(), null);
            await state.connection.currentResponse.endResponse('accepted');
        }).then(result => { completed = true; return result; });
        await turns();
        assert.ok(state.output.join('').includes('accepted'), 'response must finish without waiting for upload bytes');
        assert.equal(completed, false, 'cancel must preserve the parser until the framed body ends');
        state.push(`${tail}GET /next HTTP/1.1\r\nHost: local\r\n\r\n`);
        assert.equal(await first, true);
        assert.equal(await state.connection.handleRequest(async request => {
            assert.equal(request.url, '/next');
            previous.cancelBody();
            await state.connection.currentResponse.endResponse('next');
        }), true, 'a retained request cannot change the next response keep-alive policy');
        assert.equal(state.closes, 0);
    });
}

test('H1 response failure terminates a pending upload read', async t => {
    const fault = new Error('response producer failed');
    const state = h1Connection(t, ['POST / HTTP/1.1\r\nHost: local\r\nContent-Length: 10\r\n\r\nx']);
    let outcome;
    const handled = state.connection.handleRequest(async () => { throw fault; })
        .then(value => { outcome = value; }, error => { outcome = error; });
    await turns();
    assert.equal(outcome, fault, 'handler rejection must stop the upload instead of awaiting the peer');
    assert.equal(state.closes, 1);
    await handled;
});

test('H1 response parser keeps split final heads after informational responses', () => {
    const { HttpResponseParser } = loadProtocol('h1');
    const finalHead = 'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Final: yes\r\n\r\n';
    for (const interimStatus of [100, 103]) {
        const interim = `HTTP/1.1 ${interimStatus} ${interimStatus === 100 ? 'Continue' : 'Early Hints'}\r\nX-Info: ignored\r\n\r\n`;
        for (let split = 1; split < finalHead.length; split++) {
            const parser = new HttpResponseParser();
            const statuses = [];
            parser.onHeadersComplete = status => statuses.push(status);
            parser.feed(Buffer.from(interim + finalHead.slice(0, split)));
            parser.feed(Buffer.from(finalHead.slice(split) + 'ok'));

            assert.equal(parser.isCompleted, true, `${interimStatus} final-head split ${split}`);
            assert.deepEqual(statuses, [200], `${interimStatus} final-head split ${split}`);
            assert.deepEqual(parser.getHeaders(), [
                ['content-length', '2'],
                ['x-final', 'yes'],
            ], `${interimStatus} final-head split ${split}`);
            assert.equal(Buffer.concat(parser.getBodyChunks()).toString(), 'ok');
        }
    }
});

test('H1 chunked trailers are validated without changing client response headers', async () => {
    const { HttpResponseParser, h1 } = loadProtocol('h1');
    const responseBytes = Buffer.from(
        'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n'
        + 'X-Meta: first\r\nX-Meta: second\r\n\r\n'
        + '2\r\nok\r\n0\r\nX-Meta: trailer-one\r\n'
        + 'X-Meta: trailer-two\r\nX-Tail: final\r\n\r\n',
    );
    const expectedHeaders = [
        ['transfer-encoding', 'chunked'],
        ['x-meta', 'first'],
        ['x-meta', 'second'],
    ];
    const parser = new HttpResponseParser();
    parser.feed(responseBytes);
    assert.equal(parser.isCompleted, true);
    assert.deepEqual(parser.getHeaders(), expectedHeaders);

    let responseRead = false;
    const socket = {
        write: async () => {},
        read: async () => {
            if (responseRead) return null;
            responseRead = true;
            return responseBytes;
        },
        close() {},
    };
    const connection = await h1.client.connect(socket, {
        hostname: 'audit.test',
        port: 80,
        secure: false,
    });
    try {
        const response = await h1.client.request(connection, {
            method: 'GET',
            url: '/',
            httpVersion: '1.1',
            headers: [['host', 'audit.test']],
            body: null,
        });
        assert.deepEqual(response.headers, expectedHeaders);
        assert.equal(Buffer.from(response.body).toString(), 'ok');
    } finally {
        connection.close();
    }
});

test('H1 205 responses keep the next response separate on a reused connection', async t => {
    const { HttpResponseParser } = loadProtocol('h1');
    for (const headers of [[], [['Content-Length', '0']]]) {
        const state = h1Connection(t, [
            'GET /reset HTTP/1.1\r\nHost: local\r\n\r\n'
            + 'GET /next HTTP/1.1\r\nHost: local\r\n\r\n',
        ]);
        assert.equal(await state.connection.handleRequest(async () => {
            await state.connection.currentResponse.writeHead(205, 'Reset Content', headers);
            await state.connection.currentResponse.endResponse('discarded');
        }), true);
        assert.equal(await state.connection.handleRequest(async () => {
            await state.connection.currentResponse.endResponse('next');
        }), true);
        assert.equal(state.closes, 0);

        const bytes = Buffer.from(state.output.join(''));
        const resetResponse = new HttpResponseParser();
        const nextResponse = new HttpResponseParser();
        t.after(() => {
            resetResponse.parser.native.close();
            nextResponse.parser.native.close();
        });
        const result = resetResponse.feed(bytes);
        assert.equal(resetResponse.isCompleted, true);
        assert.equal(resetResponse.getStatusCode(), 205);
        assert.deepEqual(resetResponse.getBodyChunks(), []);
        assert.ok(resetResponse.getHeaders().some(([name, value]) => name === 'content-length' && value === '0'));
        nextResponse.feed(bytes.subarray(result.bytesConsumed));
        assert.equal(nextResponse.isCompleted, true);
        assert.equal(nextResponse.getStatusCode(), 200);
        assert.equal(Buffer.concat(nextResponse.getBodyChunks()).toString(), 'next');
        assert.deepEqual(headers, headers.length ? [['Content-Length', '0']] : []);
    }

    const invalid = h1Connection(t, ['GET / HTTP/1.1\r\nHost: local\r\n\r\n']);
    await assert.rejects(invalid.connection.handleRequest(async () => {
        await invalid.connection.currentResponse.writeHead(205, 'Reset Content', [['content-length', '5']]);
    }), /205 response requires Content-Length: 0/);
    assert.equal(invalid.output.length, 0);
});

function h2Connection(write) {
    class Session {
        nextStreamId = 1;
        request(_headers, end) {
            const id = this.nextStreamId;
            this.nextStreamId += 2;
            this.onsend(new Uint8Array([id]));
            if (end) this.onframesent(1, id, 1);
            return id;
        }
        destroy() {}
        goaway() {}
    }
    const { H2Connection } = loadProtocol('h2', { Session, constants: { DATA: 0, HEADERS: 1 } });
    let readable;
    const socket = {
        write,
        onReadable(callback) { readable = callback; },
        close() {},
    };
    const connection = new H2Connection(socket, false, false);
    return { connection, eof() { readable(null); } };
}

test('H2 transport failure emits error before close and fails every pending output', async () => {
    const fault = new Error('write failed');
    const { connection } = h2Connection(async () => { throw fault; });
    const events = [];
    connection.on({ onError: error => events.push(error), onClose: () => events.push('close') });
    const stream = connection.request([], true);
    const sent = assert.rejects(stream.waitForLocalEnd(), error => error === fault);
    await sent;
    await turns();
    assert.deepEqual(events, [fault, 'close']);
});

test('H2 stream error callbacks observe terminal state and close once', async () => {
    const { H2Stream } = loadProtocol('h2');
    let resets = 0;
    const stream = new H2Stream({ session: { reset() { resets++; } } }, 1, true);
    stream.acceptHeaders([[':method', 'POST']], 0);
    let closes = 0;
    const body = stream.bodyChunks().next();
    const read = assert.rejects(body, { code: 'ERR_HTTP2_STREAM_ERROR' });
    stream.whenError(() => {
        assert.equal(stream.remoteEnded, true);
        stream.close();
        throw new Error('listener failed');
    });
    stream.whenClosed(() => { closes++; });
    assert.throws(() => stream.acceptClose(8), /listener failed/);
    assert.equal(closes, 1, 'listener exceptions must not strand close or pending readers');
    assert.equal(resets, 0, 'a terminal stream must not reset again from its error callback');
    await read;
});
