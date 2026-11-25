(() => {
    function check(condition, message) {
        if (!condition) throw new Error(message);
    }
    function pair(manual = false, clientSettings, serverSettings) {
        const client = new h2.Session(false, clientSettings);
        const server = new h2.Session(true, serverSettings, { manualWindowUpdate: manual });
        const toServer = [], toClient = [];
        client.onsend = bytes => toServer.push(bytes.slice());
        server.onsend = bytes => toClient.push(bytes.slice());
        function drain() {
            for (let turn = 0; turn < 1000; turn++) {
                if (!toServer.length && !toClient.length) return;
                while (toServer.length) server.receive(toServer.shift());
                while (toClient.length) client.receive(toClient.shift());
            }
            throw new Error('frame pump did not quiesce');
        }
        return { client, server, drain, close() { client.destroy(); server.destroy(); } };
    }
    const headers = [[':method', 'POST'], [':path', '/'], [':scheme', 'http'], [':authority', 'local']];
    const initial = pair(false, { customSettings: { 61442: 17 } }, { customSettings: { 61441: 41 } });
    try {
        check(initial.client.localSettings.customSettings[61442] === 17,
            'initial client custom settings were not published before ACK');
        check(initial.server.localSettings.customSettings[61441] === 41,
            'initial server custom settings were not published before ACK');
        initial.drain();
        check(initial.client.remoteSettings.customSettings[61441] === 41,
            'initial server custom settings did not reach the peer');
        check(initial.server.remoteSettings.customSettings[61442] === 17,
            'initial client custom settings did not reach the peer');
        initial.client.configure({ customSettings: { 61442: 18 } });
        check(initial.client.localSettings.customSettings[61442] === 17,
            'mid-session custom settings changed before ACK');
        initial.drain();
        check(initial.client.localSettings.customSettings[61442] === 18,
            'mid-session custom settings did not advance with ACK');
    } finally {
        initial.close();
    }
    const settings = pair();
    try {
        settings.drain();
        settings.client.configure({ customSettings: { 42: 1 } });
        settings.drain();
        check(settings.client.localSettings.customSettings[42] === 1,
            'custom settings were not applied after ACK');
        settings.client.configure({ customSettings: { 42: 2 } });
        check(settings.client.localSettings.customSettings[42] === 1,
            'custom settings changed before ACK');
        settings.drain();
        check(settings.client.localSettings.customSettings[42] === 2,
            'custom settings did not advance with ACK');
    } finally {
        settings.close();
    }

    const flow = pair(true);
    try {
        let received = 0, ended = 0;
        flow.server.ondata = (_id, chunk, end) => { received += chunk.length; ended += Number(end); };
        flow.drain();
        const id = flow.client.request(headers, false);
        const payload = new Uint8Array(256 * 1024).fill(0x61);
        flow.client.write(id, payload, true);
        payload.fill(0x62);
        flow.drain();
        check(received > 0 && received < payload.length && ended === 0, 'manual flow did not block');
        let consumed = 0;
        flow.server.ondata = (_id, chunk, end) => {
            check(chunk.every(value => value === 0x61), 'DATA provider lost byte ownership');
            received += chunk.length;
            ended += Number(end);
        };
        for (let turn = 0; received < payload.length && turn < 100; turn++) {
            const available = received - consumed;
            check(available > 0, 'manual flow stalled');
            consumed += available;
            flow.server.consume(id, available);
            flow.drain();
        }
        check(received === payload.length && ended === 1, 'flow-controlled END_STREAM was lost');
        let opaque;
        flow.server.ongoaway = (_error, _last, data) => { opaque = data; };
        flow.client.goaway(0, new Uint8Array([1, 2, 3]));
        flow.drain();
        check(opaque instanceof Uint8Array && opaque.join() === '1,2,3', 'GOAWAY payload type or bytes');
    } finally {
        flow.close();
    }

    const reentrant = pair();
    try {
        reentrant.drain();
        reentrant.server.onstream = () => reentrant.server.destroy();
        reentrant.client.request(headers, true);
        reentrant.drain();
        check(reentrant.server.wantRead === undefined, 'callback destroy was not completed');
        reentrant.server.destroy();
    } finally {
        reentrant.close();
    }

    for (const operation of ['respond', 'trailers']) {
        const terminal = pair();
        let rejected = false;
        let received = 0;
        let ended = false;
        try {
            terminal.drain();
            terminal.server.onstream = streamId => {
                if (operation === 'trailers') {
                    terminal.server.respond(streamId, [[':status', '200']], false);
                }
                const fields = operation === 'respond'
                    ? [[':status', '200'], ['x-late', 'value']]
                    : [['x-late', 'value']];
                const field = fields[fields.length - 1];
                Object.defineProperty(field, 1, { get() {
                    if (operation === 'respond') {
                        terminal.server.respond(streamId, [[':status', '204']], true);
                    } else {
                        terminal.server.write(streamId, new Uint8Array([0x61]), true);
                    }
                    return 'value';
                } });
                try {
                    terminal.server[operation](streamId, fields, false);
                } catch (error) {
                    rejected = /END_STREAM/.test(String(error));
                }
            };
            terminal.client.ondata = (_id, chunk, end) => {
                received += chunk.length;
                ended ||= end;
            };
            terminal.client.request(headers, true);
            terminal.drain();
            check(rejected, `${operation} accepted headers after a getter ended the stream`);
            check(received === (operation === 'respond' ? 0 : 1),
                `${operation} changed the terminal response body`);
            if (operation === 'trailers') check(ended, 'terminal DATA was lost after reentrant trailers');
        } finally {
            terminal.close();
        }
    }

    const throwing = pair();
    try {
        throwing.drain();
        const expected = new Error('callback failure');
        throwing.server.onstream = () => { throwing.server.destroy(); throw expected; };
        throwing.client.request(headers, true);
        let caught;
        try { throwing.drain(); } catch (error) { caught = error; }
        check(caught === expected, 'callback exception was replaced or swallowed');
    } finally {
        throwing.close();
    }
})();
