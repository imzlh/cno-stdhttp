#include "../ext-h2/http2.h"
#include <stdio.h>

static void check(JSContext *ctx, int passed, const char *message) {
    if (passed && !JS_HasException(ctx)) return;
    fprintf(stderr, "%s\n", message);
    if (JS_HasException(ctx)) {
        JSValue error = JS_GetException(ctx);
        const char *text = JS_ToCString(ctx, error);
        if (text) fprintf(stderr, "%s\n", text);
        JS_FreeCString(ctx, text);
        JS_FreeValue(ctx, error);
    }
    exit(1);
}

static void evaluate(JSContext *ctx, const char *source) {
    JSValue result = JS_Eval(ctx, source, strlen(source), "h2-native-runtime", JS_EVAL_TYPE_GLOBAL);
    check(ctx, !JS_IsException(result), "HTTP/2 runtime assertion failed");
    JS_FreeValue(ctx, result);
}

static void init(JSContext *ctx) {
    JSValue ns = JS_NewObject(ctx);
    check(ctx, !JS_IsException(ns), "namespace allocation failed");
    h2_ns_init(ctx, ns);
    check(ctx, 1, "HTTP/2 initialization failed");
    JSValue global = JS_GetGlobalObject(ctx);
    check(ctx, JS_SetPropertyStr(ctx, global, "h2", ns) >= 0, "namespace installation failed");
    JS_FreeValue(ctx, global);
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: h2-native-runtime http/tests/h2-native-runtime.js\n");
        return 1;
    }
    FILE *file = fopen(argv[1], "rb");
    if (!file || fseek(file, 0, SEEK_END) != 0) return 1;
    long size = ftell(file);
    if (size < 0 || fseek(file, 0, SEEK_SET) != 0) return 1;
    char *source = malloc((size_t)size + 1);
    if (!source || fread(source, 1, (size_t)size, file) != (size_t)size) return 1;
    fclose(file);
    source[size] = '\0';

    JSRuntime *first = JS_NewRuntime();
    JSRuntime *second = JS_NewRuntime();
    if (!first || !second) return 1;
    JSContext *a = JS_NewContext(first);
    JSContext *b = JS_NewContext(second);
    JSContext *realm = JS_NewContext(first);
    if (!a || !b || !realm) return 1;

    JSClassID other = 0;
    JSClassDef definition = { .class_name = "Other" };
    check(a, JS_NewClassID(first, &other) != 0, "other class allocation failed");
    check(a, JS_NewClass(first, other, &definition) == 0, "other class registration failed");
    init(a);
    evaluate(a, "var original = new h2.Session(false); var originalId = original.nextStreamId;");
    init(b);
    check(b, JS_NewClass(second, other, &definition) == 0, "inverse registration order collided");
    init(a);
    init(realm);
    evaluate(a, "if (original.nextStreamId !== originalId) throw Error('existing session invalidated'); original.destroy();");
    evaluate(a, source);
    evaluate(b, source);
    evaluate(realm, source);

    JS_FreeContext(realm);
    JS_FreeContext(b);
    JS_FreeContext(a);
    JS_FreeRuntime(second);
    JS_FreeRuntime(first);
    free(source);
    puts("HTTP/2: inverse runtime initialization, repeat init, realms, callbacks and flow passed");
    return 0;
}
