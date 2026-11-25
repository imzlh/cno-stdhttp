let h2;
try {
    h2 = import.meta.use('@cnojs/http/ext-h2');
} catch {
    h2 = import.meta.use('ext:h2');
}

export default h2;
