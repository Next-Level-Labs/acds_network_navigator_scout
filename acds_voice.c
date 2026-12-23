/*
 * acds_voice.c - ACDS voice chat as an embeddable panel (derived from acds_voice_chat_v4.c).
 *
 *   speech in :  PulseAudio (PipeWire works through pipewire-pulse) -> energy VAD -> whisper.cpp
 *   brain     :  llama.cpp loaded in-process, OR any external command (JSON messages on stdin, text on stdout)
 *   speech out:  any command that reads text on stdin (espeak-ng by default)
 *
 * Build: stub engines by default; add -DUSE_WHISPER -DUSE_LLAMA and the include/library paths of your builds.
 * Run with GGML_CUDA_DISABLE_GRAPHS=1 so model reloads never freeze the CUDA context.
 */
#define _GNU_SOURCE
#include "acds_voice.h"
#include <errno.h>
#include <fcntl.h>
#include <glib/gstdio.h>
#include <json-glib/json-glib.h>
#include <math.h>
#include <poll.h>
#include <pulse/error.h>
#include <pulse/simple.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifdef USE_WHISPER
#include "whisper.h"
#endif
#ifdef USE_LLAMA
#include "llama.h"
#endif

#define SAMPLE_RATE 16000
#define CHUNK 480 /* 30 ms */
#define MAX_SEG_S 30

/* ------------------------------------------------------------------ config */
typedef struct {
    char whisper_model[512], llama_model[512], language[16], tts_cmd[512], llm_cmd[512], system_prompt[2048];
    int threads, ngl, n_ctx, max_tokens, silence_ms, tts_on, talk_to_type, think_mode; /* think_mode: 0 auto, 1 off, 2 on */
    double temp, vad_db;
} Cfg;

static Cfg g_cfg;
#define QUEUE_QUIT GINT_TO_POINTER(1)
static GMutex g_cfg_lock, g_stt_lock, g_llm_lock;
static volatile gint a_vad_db10 = -420, a_silence_ms = 900;

static void cfg_defaults(Cfg *c) {
    memset(c, 0, sizeof *c);
    g_strlcpy(c->language, "en", sizeof c->language);
    g_strlcpy(c->tts_cmd, "espeak-ng", sizeof c->tts_cmd);
    g_strlcpy(c->system_prompt, "You are the assistant built into the ACDS web browser. Keep answers short and conversational unless asked for detail.", sizeof c->system_prompt);
    c->threads = 4;
    c->ngl = 0;
    c->n_ctx = 8192;
    c->max_tokens = 1024;
    c->silence_ms = 900;
    c->tts_on = 1;
    c->talk_to_type = 0;
    c->temp = 0.7;
    c->vad_db = -42.0;
}
static gchar *cfg_path(void) { return g_build_filename(g_get_user_config_dir(), "acds_voice", "settings.ini", NULL); }
static void kf_s(GKeyFile *kf, const char *k, char *dst, size_t n) {
    gchar *v = g_key_file_get_string(kf, "voice", k, NULL);
    if (v)
        g_strlcpy(dst, v, n);
    g_free(v);
}
static int kf_i(GKeyFile *kf, const char *k, int def, int lo, int hi) {
    GError *e = NULL;
    int v = g_key_file_get_integer(kf, "voice", k, &e);
    if (e) {
        g_error_free(e);
        return def;
    }
    return CLAMP(v, lo, hi);
}
static double kf_d(GKeyFile *kf, const char *k, double def, double lo, double hi) {
    GError *e = NULL;
    double v = g_key_file_get_double(kf, "voice", k, &e);
    if (e) {
        g_error_free(e);
        return def;
    }
    return CLAMP(v, lo, hi);
}
static void cfg_load(Cfg *c) {
    cfg_defaults(c);
    gchar *p = cfg_path();
    GKeyFile *kf = g_key_file_new();
    if (g_key_file_load_from_file(kf, p, G_KEY_FILE_NONE, NULL)) {
        kf_s(kf, "whisper_model", c->whisper_model, sizeof c->whisper_model);
        kf_s(kf, "llama_model", c->llama_model, sizeof c->llama_model);
        kf_s(kf, "language", c->language, sizeof c->language);
        kf_s(kf, "tts_cmd", c->tts_cmd, sizeof c->tts_cmd);
        kf_s(kf, "llm_cmd", c->llm_cmd, sizeof c->llm_cmd);
        kf_s(kf, "system_prompt", c->system_prompt, sizeof c->system_prompt);
        c->threads = kf_i(kf, "threads", c->threads, 1, 128);
        c->ngl = kf_i(kf, "ngl", c->ngl, 0, 999);
        c->n_ctx = kf_i(kf, "n_ctx", c->n_ctx, 512, 131072);
        c->max_tokens = kf_i(kf, "max_tokens", c->max_tokens, 16, 32768);
        c->silence_ms = kf_i(kf, "silence_ms", c->silence_ms, 300, 4000);
        c->tts_on = kf_i(kf, "tts_on", 1, 0, 1);
        c->talk_to_type = kf_i(kf, "talk_to_type", 0, 0, 1);
        c->think_mode = kf_i(kf, "think_mode", 0, 0, 2);
        c->temp = kf_d(kf, "temp", c->temp, 0.0, 2.0);
        c->vad_db = kf_d(kf, "vad_db", c->vad_db, -70.0, -10.0);
    }
    g_key_file_free(kf);
    g_free(p);
}
static void cfg_save(const Cfg *c) {
    GKeyFile *kf = g_key_file_new();
    gchar *p = cfg_path(), *d = g_path_get_dirname(p);
    g_key_file_set_string(kf, "voice", "whisper_model", c->whisper_model);
    g_key_file_set_string(kf, "voice", "llama_model", c->llama_model);
    g_key_file_set_string(kf, "voice", "language", c->language);
    g_key_file_set_string(kf, "voice", "tts_cmd", c->tts_cmd);
    g_key_file_set_string(kf, "voice", "llm_cmd", c->llm_cmd);
    g_key_file_set_string(kf, "voice", "system_prompt", c->system_prompt);
    g_key_file_set_integer(kf, "voice", "threads", c->threads);
    g_key_file_set_integer(kf, "voice", "ngl", c->ngl);
    g_key_file_set_integer(kf, "voice", "n_ctx", c->n_ctx);
    g_key_file_set_integer(kf, "voice", "max_tokens", c->max_tokens);
    g_key_file_set_integer(kf, "voice", "silence_ms", c->silence_ms);
    g_key_file_set_integer(kf, "voice", "tts_on", c->tts_on);
    g_key_file_set_integer(kf, "voice", "talk_to_type", c->talk_to_type);
    g_key_file_set_integer(kf, "voice", "think_mode", c->think_mode);
    g_key_file_set_double(kf, "voice", "temp", c->temp);
    g_key_file_set_double(kf, "voice", "vad_db", c->vad_db);
    gsize n;
    gchar *data = g_key_file_to_data(kf, &n, NULL);
    g_mkdir_with_parents(d, 0700);
    g_file_set_contents(p, data, n, NULL);
    g_free(data);
    g_free(p);
    g_free(d);
    g_key_file_free(kf);
}
static void cfg_snapshot(Cfg *dst) {
    g_mutex_lock(&g_cfg_lock);
    *dst = g_cfg;
    g_mutex_unlock(&g_cfg_lock);
}

/* ------------------------------------------------------- action block parser */
#define ACT_MARK "<<ACTION"
/* Find the end of an action block that starts at p (which points at ACT_MARK).  Returns pointer just past ">>",
 * or NULL when the block is not complete yet.  body and blen receive the JSON text between marker and ">>". */
static const char *act_scan(const char *p, const char **body, gsize *blen) {
    const char *s = p + strlen(ACT_MARK);
    gboolean in_str = FALSE, esc = FALSE;
    for (const char *q = s; *q; q++) {
        if (in_str) {
            if (esc)
                esc = FALSE;
            else if (*q == '\\')
                esc = TRUE;
            else if (*q == '"')
                in_str = FALSE;
            continue;
        }
        if (*q == '"') {
            in_str = TRUE;
            continue;
        }
        if (q[0] == '>' && q[1] == '>') {
            if (body)
                *body = s;
            if (blen)
                *blen = (gsize)(q - s);
            return q + 2;
        }
    }
    return NULL;
}
void voice_extract_actions(const char *raw, GPtrArray *out) {
    if (!raw)
        return;
    for (const char *p = raw; (p = strstr(p, ACT_MARK));) {
        const char *b;
        gsize bl;
        const char *e = act_scan(p, &b, &bl);
        if (!e)
            break;
        gchar *j = g_strndup(b, bl);
        g_strstrip(j);
        g_ptr_array_add(out, j);
        p = e;
    }
}
char *voice_strip_actions(const char *raw) {
    GString *o = g_string_new(NULL);
    const char *p = raw ? raw : "";
    for (;;) {
        const char *m = strstr(p, ACT_MARK);
        if (!m) {
            g_string_append(o, p);
            break;
        }
        g_string_append_len(o, p, m - p);
        const char *e = act_scan(m, NULL, NULL);
        if (!e)
            break; /* partial block: hide the rest */
        p = e;
    }
    /* a trailing fragment such as "<" or "<<ACT" may be the start of a block: hold it back */
    for (int k = (int)strlen(ACT_MARK) - 1; k >= 1; k--)
        if ((int)o->len >= k && strncmp(o->str + o->len - k, ACT_MARK, k) == 0) {
            g_string_truncate(o, o->len - k);
            break;
        }
    return g_string_free(o, FALSE);
}

/* ------------------------------------------------------------ chat history */
typedef struct {
    int role;
    char *text;
} Msg; /* 0 system, 1 user, 2 assistant */
static const char *k_roles[] G_GNUC_UNUSED = {"system", "user", "assistant"};

typedef void (*TokCb)(int kind, const char *s, gpointer ud); /* kind 0 = text, 1 = still thinking */
typedef struct {
    const char *name;
    gboolean (*load)(const Cfg *, char *err, size_t n);
    void (*chat)(const Cfg *, const Msg *, int n, TokCb, gpointer, volatile gint *stop);
    void (*unload)(void);
} LlmBackend;
typedef struct {
    const char *name;
    gboolean (*load)(const Cfg *, char *err, size_t n);
    gchar *(*transcribe)(const Cfg *, const float *pcm, int n);
    void (*unload)(void);
} SttBackend;

/* ----------------------------------------------------------- stub backends */
static gboolean stub_load(const Cfg *c, char *e, size_t n) {
    (void)c;
    (void)e;
    (void)n;
    return TRUE;
}
static void stub_unload(void) {}
static gchar *stub_stt(const Cfg *c, const float *pcm, int n) {
    (void)c;
    (void)pcm;
    return g_strdup_printf("(stub transcript: %.1f seconds of speech)", n / (double)SAMPLE_RATE);
}
static void stub_chat(const Cfg *c, const Msg *m, int n, TokCb cb, gpointer ud, volatile gint *stop) {
    (void)c;
    gchar *reply = g_strdup_printf("[stub model - build with -DUSE_LLAMA for the real one] You said: %s. This is a streaming test reply, one word at a time.", n ? m[n - 1].text : "");
    gchar **w = g_strsplit(reply, " ", -1);
    cb(1, "", ud);
    g_usleep(300000);
    for (int i = 0; w[i] && !g_atomic_int_get(stop); i++) {
        gchar *t = g_strdup_printf("%s%s", i ? " " : "", w[i]);
        cb(0, t, ud);
        g_free(t);
        g_usleep(60000);
    }
    g_strfreev(w);
    g_free(reply);
}
static const SttBackend stt_stub = {"stub (no whisper)", stub_load, stub_stt, stub_unload};
static const LlmBackend llm_stub = {"stub (no llama)", stub_load, stub_chat, stub_unload};

/* ------------------------------------------------------- reasoning filter
 * Models that reason (Qwen3, DeepSeek-R1 and friends) wrap their reasoning in <think>...</think>.  That text is not
 * the answer: it is hidden here (the chat shows "Assistant is thinking...") and only what follows is shown and spoken.
 * Works on a stream, tolerates tags split across chunks, and also handles templates that pre-fill the opening tag
 * (the reply then contains only the closing tag). */
enum { THINK_AUTO = 0, THINK_OFF = 1, THINK_ON = 2 };
typedef struct {
    GString *held;
    gboolean in_think, strip_ws, any, signalled;
} ThinkF;
static const char *const TF_OPEN[] = {"<think>", "<thinking>", NULL};
static const char *const TF_CLOSE[] = {"</think>", "</thinking>", NULL};
static ThinkF *tf_new(gboolean prefilled) {
    ThinkF *f = g_new0(ThinkF, 1);
    f->held = g_string_new(NULL);
    f->in_think = prefilled;
    f->strip_ws = TRUE;
    return f;
}
static void tf_free(ThinkF *f) {
    if (!f)
        return;
    g_string_free(f->held, TRUE);
    g_free(f);
}
static const char *tf_find(const char *s, const char *const *tags, const char **which) {
    const char *best = NULL;
    for (int i = 0; tags[i]; i++) {
        const char *p = strstr(s, tags[i]);
        if (p && (!best || p < best)) {
            best = p;
            *which = tags[i];
        }
    }
    return best;
}
/* length of a trailing piece of s that could still turn into one of the tags */
static gsize tf_partial(const char *s, const char *const *a, const char *const *b) {
    gsize len = strlen(s), best = 0;
    for (int pass = 0; pass < 2; pass++) {
        const char *const *tags = pass ? b : a;
        if (!tags)
            continue;
        for (int i = 0; tags[i]; i++) {
            gsize tl = strlen(tags[i]);
            for (gsize k = MIN(tl - 1, len); k > best; k--)
                if (!strncmp(s + len - k, tags[i], k)) {
                    best = k;
                    break;
                }
        }
    }
    return best;
}
static gsize tf_emit(ThinkF *f, const char *s, gsize n, TokCb cb, gpointer ud) {
    while (f->strip_ws && n && (*s == ' ' || *s == '\n' || *s == '\r' || *s == '\t')) {
        s++;
        n--;
    }
    if (!n)
        return 0;
    f->strip_ws = FALSE;
    f->any = TRUE;
    gchar *t = g_strndup(s, n);
    cb(0, t, ud);
    g_free(t);
    return n;
}
/* feed more reply text; returns how many visible bytes were passed on */
static gsize tf_feed(ThinkF *f, const char *text, TokCb cb, gpointer ud) {
    gsize out = 0;
    g_string_append(f->held, text);
    for (;;) {
        const char *s = f->held->str, *w = NULL;
        if (f->in_think) {
            const char *p = tf_find(s, TF_CLOSE, &w);
            if (p) {
                g_string_erase(f->held, 0, (gssize)((p - s) + strlen(w)));
                f->in_think = FALSE;
                f->strip_ws = TRUE;
                continue;
            }
            gsize keep = tf_partial(s, TF_CLOSE, NULL);
            g_string_erase(f->held, 0, (gssize)(f->held->len - keep));
            if (!f->signalled) {
                f->signalled = TRUE;
                cb(1, "", ud);
            }
            break;
        }
        const char *op = tf_find(s, TF_OPEN, &w), *cw = NULL;
        const char *cl = f->any ? NULL : tf_find(s, TF_CLOSE, &cw);
        if (cl && (!op || cl < op)) {            /* a closing tag with no opening one: everything before it was reasoning */
            g_string_erase(f->held, 0, (gssize)((cl - s) + strlen(cw)));
            f->strip_ws = TRUE;
            continue;
        }
        if (op) {
            out += tf_emit(f, s, (gsize)(op - s), cb, ud);
            g_string_erase(f->held, 0, (gssize)((op - s) + strlen(w)));
            f->in_think = TRUE;
            f->signalled = FALSE;
            continue;
        }
        gsize hold = tf_partial(s, TF_OPEN, f->any ? NULL : TF_CLOSE);
        gsize n = f->held->len - hold;
        out += tf_emit(f, s, n, cb, ud);
        g_string_erase(f->held, 0, (gssize)n);
        break;
    }
    return out;
}
static void tf_flush(ThinkF *f, TokCb cb, gpointer ud) {
    if (!f->in_think && f->held->len)
        tf_emit(f, f->held->str, f->held->len, cb, ud);
    g_string_truncate(f->held, 0);
}
/* does the prompt already end inside an opened reasoning block? (e.g. DeepSeek-R1 templates end with "<think>\n") */
static G_GNUC_UNUSED gboolean tf_prompt_prefilled(const char *prompt) {
    gsize n = strlen(prompt);
    while (n && g_ascii_isspace(prompt[n - 1]))
        n--;
    for (int i = 0; TF_OPEN[i]; i++) {
        gsize tl = strlen(TF_OPEN[i]);
        if (n >= tl && !strncmp(prompt + n - tl, TF_OPEN[i], tl))
            return TRUE;
    }
    return FALSE;
}
typedef struct {
    TokCb cb;
    gpointer ud;
    ThinkF *tf;
} TfCtx;
static void tf_cb(int kind, const char *s, gpointer ud) {
    TfCtx *c = ud;
    if (kind == 1)
        c->cb(1, s, c->ud);
    else
        tf_feed(c->tf, s, c->cb, c->ud);
}

/* ------------------------------------------------------------ whisper.cpp */
#ifdef USE_WHISPER
static struct whisper_context *g_wctx;
static gboolean whisper_be_load(const Cfg *c, char *err, size_t n) {
    struct whisper_context_params cp = whisper_context_default_params();
    g_wctx = whisper_init_from_file_with_params(c->whisper_model, cp);
    if (!g_wctx) {
        g_snprintf(err, n, "whisper could not load %s", c->whisper_model);
        return FALSE;
    }
    return TRUE;
}
static void whisper_be_unload(void) {
    if (g_wctx)
        whisper_free(g_wctx);
    g_wctx = NULL;
}
static gchar *whisper_be_run(const Cfg *c, const float *pcm, int n) {
    if (!g_wctx)
        return NULL;
    struct whisper_full_params p = whisper_full_default_params(WHISPER_SAMPLING_GREEDY);
    p.print_progress = p.print_realtime = p.print_timestamps = p.print_special = false;
    p.translate = false;
    p.no_timestamps = true;
    p.single_segment = false;
    p.no_context = true;
    p.language = c->language[0] ? c->language : "en";
    p.detect_language = strcmp(p.language, "auto") == 0;
    p.n_threads = c->threads;
    float *buf = NULL;
    int len = n;
    if (n < SAMPLE_RATE * 11 / 10) {
        len = SAMPLE_RATE * 11 / 10;
        buf = g_new0(float, len);
        memcpy(buf, pcm, sizeof(float) * n);
        pcm = buf;
    }
    gchar *out = NULL;
    if (whisper_full(g_wctx, p, pcm, len) == 0) {
        GString *s = g_string_new(NULL);
        for (int i = 0, ns = whisper_full_n_segments(g_wctx); i < ns; i++)
            g_string_append(s, whisper_full_get_segment_text(g_wctx, i));
        out = g_string_free(s, FALSE);
    }
    g_free(buf);
    return out;
}
static const SttBackend stt_whisper = {"whisper.cpp", whisper_be_load, whisper_be_run, whisper_be_unload};
#endif

/* -------------------------------------------------------------- llama.cpp */
#ifdef USE_LLAMA
static struct llama_model *g_lmodel;
static struct llama_context *g_lctx;
static const struct llama_vocab *g_lvocab;

static gboolean llama_be_load(const Cfg *c, char *err, size_t n) {
    static gboolean init_done = FALSE;
    if (!init_done) {
        llama_backend_init();
        init_done = TRUE;
    }
    struct llama_model_params mp = llama_model_default_params();
    mp.n_gpu_layers = c->ngl;
    g_lmodel = llama_model_load_from_file(c->llama_model, mp);
    if (!g_lmodel) {
        g_snprintf(err, n, "llama could not load %s", c->llama_model);
        return FALSE;
    }
    g_lvocab = llama_model_get_vocab(g_lmodel);
    struct llama_context_params cp = llama_context_default_params();

    cp.n_ctx = c->n_ctx;
    cp.n_batch = MIN(c->n_ctx, 2048);
    cp.n_threads = c->threads;
    cp.n_threads_batch = c->threads;
    g_lctx = llama_init_from_model(g_lmodel, cp);
    if (!g_lctx) {
        g_snprintf(err, n, "llama could not create a context (n_ctx too big?)");
        llama_model_free(g_lmodel);
        g_lmodel = NULL;
        return FALSE;
    }
    return TRUE;
}
static void llama_be_unload(void) {
    if (g_lctx)
        llama_free(g_lctx);
    if (g_lmodel)
        llama_model_free(g_lmodel);
    g_lctx = NULL;
    g_lmodel = NULL;
}
static gchar *harmony_visible(const char *raw) {
    const char *fin = strstr(raw, "<|channel|>final<|message|>");
    gchar *vis;
    if (fin) {
        const char *start = strstr(raw, "<|channel|>final<|message|>");
        const char *last = start;
        for (const char *p = start; (p = strstr(p + 1, "<|channel|>final<|message|>"));)
            last = p;
        start = last + strlen("<|channel|>final<|message|>");
        vis = g_strdup(start);
        char *e1 = strstr(vis, "<|return|>"), *e2 = strstr(vis, "<|end|>");
        if (e1)
            *e1 = 0;
        if (e2)
            *e2 = 0;
    } else if (strstr(raw, "<|channel|>") || strstr(raw, "<|start|>"))
        vis = g_strdup("");
    else
        vis = g_strdup(raw);
    char *lt = strstr(vis, "<|");
    if (!lt) {
        char *p = strrchr(vis, '<');
        if (p && !p[1])
            *p = 0;
    } else if (!strstr(lt, "|>"))
        *lt = 0;
    return vis;
}
static int llama_count(const char *text, gboolean first) {
    int n = -llama_tokenize(g_lvocab, text, (int32_t)strlen(text), NULL, 0, first, TRUE);
    return n < 0 ? 0 : n;
}
static void llama_be_chat(const Cfg *c, const Msg *m, int n, TokCb cb, gpointer ud, volatile gint *stop) {
    if (!g_lctx) {
        cb(0, "[llama model is not loaded]", ud);
        return;
    }
    const char *tmpl = llama_model_chat_template(g_lmodel, NULL);
    struct llama_chat_message *cm = g_new0(struct llama_chat_message, n);
    int first = 1;
    gchar *prompt = NULL;
    for (;;) {
        int cnt = 0;
        cm[cnt].role = k_roles[m[0].role];
        cm[cnt].content = m[0].text;
        cnt++;
        for (int i = first; i < n; i++) {
            cm[cnt].role = k_roles[m[i].role];
            cm[cnt].content = m[i].text;
            cnt++;
        }
        int cap = 4096;
        for (int i = 0; i < cnt; i++)
            cap += 2 * (int)strlen(cm[i].content) + 64;
        char *buf = g_malloc(cap);
        /* the format comes from the loaded model itself; a model without a usable template falls back to ChatML */
        const char *use = tmpl ? tmpl : "chatml";
        int need = llama_chat_apply_template(use, cm, cnt, TRUE, buf, cap);
        if (need < 0 && tmpl) {
            use = "chatml";
            need = llama_chat_apply_template(use, cm, cnt, TRUE, buf, cap);
        }
        if (need > cap) {
            buf = g_realloc(buf, need + 1);
            need = llama_chat_apply_template(use, cm, cnt, TRUE, buf, need + 1);
        }
        if (need < 0) {
            g_free(buf);
            g_free(cm);
            cb(0, "[this model has no usable chat template]", ud);
            return;
        }
        buf[need] = 0;
        g_free(prompt);
        prompt = buf;
        if (llama_count(prompt, TRUE) + c->max_tokens < c->n_ctx || first >= n - 1)
            break;
        first++;
    }
    g_free(cm);
    /* thinking: only models whose own template mentions <think> are touched, and only as the Think setting asks */
    gboolean has_think = tmpl && strstr(tmpl, "<think>");
    gboolean prefilled = tf_prompt_prefilled(prompt);
    if (has_think && c->think_mode == THINK_OFF) {
        gchar *p2 = g_strconcat(prompt, prefilled ? "</think>\n\n" : "<think>\n\n</think>\n\n", NULL);
        g_free(prompt);
        prompt = p2;
        prefilled = FALSE;
    } else if (has_think && c->think_mode == THINK_ON && !prefilled) {
        gchar *p2 = g_strconcat(prompt, "<think>\n", NULL);
        g_free(prompt);
        prompt = p2;
        prefilled = TRUE;
    }
    int np = -llama_tokenize(g_lvocab, prompt, (int32_t)strlen(prompt), NULL, 0, TRUE, TRUE);
    llama_token *tok = g_new(llama_token, np > 0 ? np : 1);
    np = llama_tokenize(g_lvocab, prompt, (int32_t)strlen(prompt), tok, np, TRUE, TRUE);
    g_free(prompt);
    if (np <= 0 || np >= c->n_ctx) {
        g_free(tok);
        cb(0, "[prompt does not fit the context window]", ud);
        return;
    }
    llama_memory_clear(llama_get_memory(g_lctx), TRUE);
    struct llama_sampler *sm = llama_sampler_chain_init(llama_sampler_chain_default_params());
    llama_sampler_chain_add(sm, llama_sampler_init_top_k(40));
    llama_sampler_chain_add(sm, llama_sampler_init_top_p(0.95f, 1));
    llama_sampler_chain_add(sm, llama_sampler_init_temp((float)c->temp));
    llama_sampler_chain_add(sm, llama_sampler_init_dist((uint32_t)g_random_int()));
    int nb = MIN(c->n_ctx, 2048), ok = 1;
    for (int i = 0; i < np && ok && !g_atomic_int_get(stop); i += nb) {
        struct llama_batch b = llama_batch_get_one(tok + i, MIN(nb, np - i));
        if (llama_decode(g_lctx, b) != 0)
            ok = 0;
    }
    GString *raw = g_string_new(NULL);
    gsize emitted = 0;
    int thinking_sent = 0, ans = 0;
    ThinkF *tf = tf_new(prefilled);
    if (prefilled) {
        cb(1, "", ud);
        thinking_sent = 1;
    }
    /* reasoning does not count against the reply length, but the context window still bounds everything */
    int maxgen = MIN(c->n_ctx - np - 4, c->max_tokens + (c->think_mode == THINK_OFF ? 0 : 4096));
    for (int i = 0; ok && i < maxgen && ans < c->max_tokens && !g_atomic_int_get(stop); i++) {
        llama_token t = llama_sampler_sample(sm, g_lctx, -1);
        if (llama_vocab_is_eog(g_lvocab, t))
            break;
        char piece[256];
        int pl = llama_token_to_piece(g_lvocab, t, piece, sizeof piece - 1, 0, TRUE);
        if (pl > 0) {
            g_string_append_len(raw, piece, pl);
        }
        gchar *vis = harmony_visible(raw->str);
        if (strlen(vis) > emitted) {
            if (tf_feed(tf, vis + emitted, cb, ud))
                ans++;
            emitted = strlen(vis);
        } else if (!emitted && !thinking_sent) {
            cb(1, "", ud);
            thinking_sent = 1;
        }
        g_free(vis);
        if (strstr(raw->str, "<|return|>"))
            break;
        struct llama_batch b = llama_batch_get_one(&t, 1);
        if (llama_decode(g_lctx, b) != 0)
            break;
    }
    tf_flush(tf, cb, ud);
    tf_free(tf);
    g_string_free(raw, TRUE);
    llama_sampler_free(sm);
    g_free(tok);
}
/* a short description of what the loaded model's own template says, for the status line */
static gchar *llama_be_info(void) {
    const char *t = g_lmodel ? llama_model_chat_template(g_lmodel, NULL) : NULL;
    const char *kind = !t ? "none, using ChatML" : strstr(t, "<|channel|>") ? "gpt-oss" : strstr(t, "<|im_start|>") ? "ChatML" : strstr(t, "<|start_header_id|>") ? "Llama 3" :
                       strstr(t, "<start_of_turn>") ? "Gemma" : strstr(t, "[INST]") ? "Mistral" : "custom";
    return g_strdup_printf("template: %s, thinking tags: %s", kind, t && strstr(t, "<think>") ? "yes" : "no");
}
static const LlmBackend llm_llama = {"llama.cpp", llama_be_load, llama_be_chat, llama_be_unload};
#endif
static const SttBackend *g_stt = &stt_stub;
static const LlmBackend *g_llm = &llm_stub;

/* ------------------------------------------------- external command backend */
/* The command receives {"messages":[{"role":"system|user|assistant","content":"..."}]} on stdin and prints the reply on
 * stdout; output is streamed as it arrives.  Use it to put any model behind the browser (a script that calls an HTTP
 * API, a different local runtime, a test double ...). */
static gboolean cmd_be_load(const Cfg *c, char *err, size_t n) {
    gchar **argv = NULL;
    GError *e = NULL;
    if (!g_shell_parse_argv(c->llm_cmd, NULL, &argv, &e)) {
        g_snprintf(err, n, "AI command: %s", e->message);
        g_error_free(e);
        return FALSE;
    }
    g_strfreev(argv);
    return TRUE;
}
static void cmd_emit_utf8(GString *pend, TokCb cb, gpointer ud) {
    gsize pos = 0;
    while (pos < pend->len) {
        const char *p = pend->str + pos, *end;
        gsize rem = pend->len - pos;
        if (g_utf8_validate(p, (gssize)rem, &end)) {
            gchar *t = g_strndup(p, rem);
            cb(0, t, ud);
            g_free(t);
            pos = pend->len;
            break;
        }
        if (end > p) {
            gchar *t = g_strndup(p, end - p);
            cb(0, t, ud);
            g_free(t);
            pos += end - p;
            continue;
        }
        gsize left = pend->len - pos;
        if (left < 4 && g_utf8_get_char_validated(p, (gssize)left) == (gunichar)-2)
            break; /* truncated char: wait for more */
        cb(0, "\xEF\xBF\xBD", ud);
        pos++;
    }
    g_string_erase(pend, 0, pos);
}
static void cmd_be_chat_raw(const Cfg *c, const Msg *m, int n, TokCb cb, gpointer ud, volatile gint *stop) {
    gchar **argv = NULL;
    GError *e = NULL;
    if (!g_shell_parse_argv(c->llm_cmd, NULL, &argv, &e)) {
        cb(0, "[bad AI command]", ud);
        if (e)
            g_error_free(e);
        return;
    }
    JsonBuilder *jb = json_builder_new();
    json_builder_begin_object(jb);
    json_builder_set_member_name(jb, "messages");
    json_builder_begin_array(jb);
    for (int i = 0; i < n; i++) {
        json_builder_begin_object(jb);
        json_builder_set_member_name(jb, "role");
        json_builder_add_string_value(jb, k_roles[m[i].role]);
        json_builder_set_member_name(jb, "content");
        json_builder_add_string_value(jb, m[i].text);
        json_builder_end_object(jb);
    }
    json_builder_end_array(jb);
    json_builder_end_object(jb);
    JsonGenerator *jg = json_generator_new();
    JsonNode *root = json_builder_get_root(jb);
    json_generator_set_root(jg, root);
    gsize jl = 0;
    gchar *js = json_generator_to_data(jg, &jl);
    json_node_unref(root);
    g_object_unref(jg);
    g_object_unref(jb);

    GPid pid = 0;
    gint in_fd = -1, out_fd = -1;
    if (!g_spawn_async_with_pipes(NULL, argv, NULL, G_SPAWN_SEARCH_PATH | G_SPAWN_DO_NOT_REAP_CHILD | G_SPAWN_STDERR_TO_DEV_NULL,
                                  NULL, NULL, &pid, &in_fd, &out_fd, NULL, &e)) {
        gchar *t = g_strdup_printf("[AI command failed to start: %s]", e->message);
        cb(0, t, ud);
        g_free(t);
        g_error_free(e);
        g_free(js);
        g_strfreev(argv);
        return;
    }
    fcntl(in_fd, F_SETFL, fcntl(in_fd, F_GETFL) | O_NONBLOCK);
    gsize wpos = 0;
    GString *pend = g_string_new(NULL);
    gboolean got = FALSE;
    char buf[4096];
    while (!g_atomic_int_get(stop)) {
        struct pollfd pf[2];
        int np = 0, in_idx = -1;
        pf[np].fd = out_fd;
        pf[np].events = POLLIN;
        np++;
        if (in_fd >= 0) {
            in_idx = np;
            pf[np].fd = in_fd;
            pf[np].events = POLLOUT;
            np++;
        }
        int r = poll(pf, np, 100);
        if (r < 0 && errno != EINTR)
            break;
        if (r <= 0)
            continue;
        if (in_idx >= 0 && (pf[in_idx].revents & (POLLOUT | POLLERR | POLLHUP))) {
            ssize_t w = wpos < jl ? write(in_fd, js + wpos, jl - wpos) : 0;
            if (w > 0)
                wpos += (gsize)w;
            if (w < 0 && errno != EAGAIN && errno != EINTR)
                wpos = jl;
            if (wpos >= jl) {
                close(in_fd);
                in_fd = -1;
            }
        }
        if (pf[0].revents & (POLLIN | POLLHUP)) {
            ssize_t k = read(out_fd, buf, sizeof buf);
            if (k > 0) {
                g_string_append_len(pend, buf, k);
                cmd_emit_utf8(pend, cb, ud);
                got = TRUE;
            } else if (k == 0)
                break;
        }
    }
    if (in_fd >= 0)
        close(in_fd);
    close(out_fd);
    if (g_atomic_int_get(stop))
        kill(pid, SIGKILL);
    int st;
    waitpid(pid, &st, 0);
    g_spawn_close_pid(pid);
    if (!got && !g_atomic_int_get(stop))
        cb(0, "[the AI command produced no output]", ud);
    g_string_free(pend, TRUE);
    g_free(js);
    g_strfreev(argv);
}
static void cmd_be_chat(const Cfg *c, const Msg *m, int n, TokCb cb, gpointer ud, volatile gint *stop) {
    TfCtx tc = {cb, ud, tf_new(FALSE)};
    cmd_be_chat_raw(c, m, n, tf_cb, &tc, stop);
    tf_flush(tc.tf, cb, ud);
    tf_free(tc.tf);
}
static const LlmBackend llm_cmd = {"external command", cmd_be_load, cmd_be_chat, stub_unload};

/* ------------------------------------------------------------------- state */
enum { PH_IDLE,
       PH_STT,
       PH_THINK,
       PH_SPEAK,
       PH_LOAD };
static struct {
    GtkWidget *root, *stack, *chat_box, *chat_scroll, *entry, *send_btn, *mic_btn, *ptt_btn, *meter, *state_lbl, *status,
        *heard_lbl, *speak_chk, *talk_type_chk;
    GtkWidget *f_whisper, *f_llama, *s_threads, *s_ngl, *s_ctx, *s_maxtok, *s_silence, *s_temp, *s_vad, *e_lang, *e_tts, *e_llm, *t_sys, *c_think;
    GtkCssProvider *css;
    GPtrArray *hist;
    GtkWidget *cur_label;
    GString *cur_text;
    gsize vis_emitted;
    int busy, phase, from_voice, updating, streaming, agent_wait, dead, inited;
    guint gen, tick_id;
    GQueue *tts_q;
    GPid tts_pid;
    GString *tts_buf;
    int tts_running;
    char backend_info[256];
    VoiceHooks hooks;
    VoicePalette pal;
    GThread *t_cap, *t_stt, *t_llm;
} G;
static volatile gint cap_enabled = 0, cap_ptt = 0, cap_gate = 0, cap_run = 1, cap_calib = 0, cap_speech = 0, llm_stop = 0;
static volatile gfloat cap_db = -90.0f;
static const char *g_wav_path;
static GAsyncQueue *stt_q, *llm_q;
typedef struct {
    Msg *m;
    int n;
    guint gen;
    Cfg cfg;
} Req;
typedef struct {
    guint gen;
    gchar *text;
} TokMsg;

/* --------------------------------------------------------- thread-safe posts */
static gboolean idle_status(gpointer d) {
    if (!G.dead)
        gtk_label_set_text(GTK_LABEL(G.status), d);
    g_free(d);
    return FALSE;
}
static void post_status(const char *fmt, ...) G_GNUC_PRINTF(1, 2);
static void post_status(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    gchar *s = g_strdup_vprintf(fmt, ap);
    va_end(ap);
    g_idle_add(idle_status, s);
}
static gboolean idle_phase(gpointer d) {
    if (!G.dead)
        G.phase = GPOINTER_TO_INT(d);
    return FALSE;
}
static void post_phase(int p) { g_idle_add(idle_phase, GINT_TO_POINTER(p)); }

/* --------------------------------------------------------------- chat view */
static GtkWidget *add_bubble(int role, const char *text, gboolean voice) {
    /* role: 1 you, 2 assistant, 3 note */
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2), *body = gtk_label_new(text);
    if (role != 3) {
        GtkWidget *who = gtk_label_new(NULL);
        gchar *w = g_strdup_printf("%s%s", role == 1 ? "You" : "Assistant", voice ? "  (voice)" : "");
        gtk_label_set_text(GTK_LABEL(who), w);
        g_free(w);
        gtk_widget_set_halign(who, role == 1 ? GTK_ALIGN_END : GTK_ALIGN_START);
        gtk_style_context_add_class(gtk_widget_get_style_context(who), "chat-who");
        gtk_box_pack_start(GTK_BOX(box), who, FALSE, FALSE, 0);
    }
    gtk_label_set_line_wrap(GTK_LABEL(body), TRUE);
    gtk_label_set_line_wrap_mode(GTK_LABEL(body), PANGO_WRAP_WORD_CHAR);
    gtk_label_set_selectable(GTK_LABEL(body), role != 3);
    gtk_label_set_xalign(GTK_LABEL(body), 0);
    gtk_label_set_max_width_chars(GTK_LABEL(body), 60);
    gtk_widget_set_halign(body, role == 1 ? GTK_ALIGN_END : GTK_ALIGN_START);
    gtk_style_context_add_class(gtk_widget_get_style_context(body), role == 1 ? "chat-user" : role == 2 ? "chat-ai"
                                                                                                        : "chat-note");
    gtk_box_pack_start(GTK_BOX(box), body, FALSE, FALSE, 0);
    gtk_widget_set_margin_start(box, 8);
    gtk_widget_set_margin_end(box, 8);
    gtk_widget_set_margin_top(box, 5);
    gtk_box_pack_start(GTK_BOX(G.chat_box), box, FALSE, FALSE, 0);
    gtk_widget_show_all(box);
    return body;
}
static gboolean scroll_down(gpointer d) {
    (void)d;
    if (G.dead)
        return FALSE;
    GtkAdjustment *a = gtk_scrolled_window_get_vadjustment(GTK_SCROLLED_WINDOW(G.chat_scroll));
    gtk_adjustment_set_value(a, gtk_adjustment_get_upper(a) - gtk_adjustment_get_page_size(a));
    return FALSE;
}
static void hist_add(int role, const char *text) {
    Msg *m = g_new0(Msg, 1);
    m->role = role;
    m->text = g_strdup(text);
    g_ptr_array_add(G.hist, m);
}
static void msg_free(gpointer p) {
    Msg *m = p;
    g_free(m->text);
    g_free(m);
}

/* -------------------------------------------------------------------- TTS */
static gboolean tts_active(void) { return G.tts_running || !g_queue_is_empty(G.tts_q); }
static void update_send_btn(void) {
    gtk_button_set_label(GTK_BUTTON(G.send_btn), (G.busy || tts_active()) ? "Stop" : "Send");
}
static void maybe_ungate(void) {
    if (!G.busy && !tts_active()) {
        g_atomic_int_set(&cap_gate, 0);
        if (G.phase == PH_SPEAK || G.phase == PH_THINK)
            G.phase = PH_IDLE;
        update_send_btn();
    }
}
static void tts_pump(void);
static void tts_exited(GPid pid, gint status, gpointer d) {
    (void)status;
    (void)d;
    g_spawn_close_pid(pid);
    if (G.dead)
        return;
    if (pid == G.tts_pid) {
        G.tts_running = 0;
        G.tts_pid = 0;
    }
    tts_pump();
    maybe_ungate();
}
static void tts_pump(void) {
    if (G.tts_running || g_queue_is_empty(G.tts_q))
        return;
    gchar *text = g_queue_pop_head(G.tts_q);
    Cfg c;
    cfg_snapshot(&c);
    gchar **argv = NULL;
    GError *e = NULL;
    gint in_fd = -1;
    GPid pid = 0;
    if (!c.tts_on || !c.tts_cmd[0] || !g_shell_parse_argv(c.tts_cmd, NULL, &argv, &e)) {
        if (e)
            g_error_free(e);
        g_free(text);
        tts_pump();
        return;
    }
    g_atomic_int_set(&cap_gate, 1); /* half duplex: the microphone stays shut while speaking */
    if (!g_spawn_async_with_pipes(NULL, argv, NULL, G_SPAWN_SEARCH_PATH | G_SPAWN_DO_NOT_REAP_CHILD | G_SPAWN_STDOUT_TO_DEV_NULL | G_SPAWN_STDERR_TO_DEV_NULL,
                                  NULL, NULL, &pid, &in_fd, NULL, NULL, &e)) {
        post_status("Speech command failed: %s", e->message);
        g_error_free(e);
    } else {
        size_t len = strlen(text);
        if (len > 4000)
            len = 4000;
        if (write(in_fd, text, len) < 0) {
        }
        close(in_fd);
        G.tts_running = 1;
        G.tts_pid = pid;
        G.phase = PH_SPEAK;
        update_send_btn();
        g_child_watch_add(pid, tts_exited, NULL);
    }
    g_strfreev(argv);
    g_free(text);
    if (!G.tts_running) {
        tts_pump();
        maybe_ungate();
    }
}
static void tts_clear(void) {
    gpointer q;
    while ((q = g_queue_pop_head(G.tts_q)))
        g_free(q);
    g_string_truncate(G.tts_buf, 0);
    if (G.tts_running && G.tts_pid)
        kill(G.tts_pid, SIGKILL); /* the child watch reaps it */
    G.tts_running = 0;
    G.tts_pid = 0;
    if (!G.dead)
        update_send_btn();
}
static void tts_push(const char *s) {
    gchar *t = g_strdup(s);
    for (char *p = t; *p; p++)
        if (*p == '*' || *p == '#' || *p == '`' || *p == '_')
            *p = ' ';
    g_strstrip(t);
    if (*t) {
        g_queue_push_tail(G.tts_q, t);
        tts_pump();
    } else
        g_free(t);
}
static void tts_feed(const char *delta, gboolean flush) {
    Cfg c;
    cfg_snapshot(&c);
    if (!c.tts_on)
        return;
    if (delta)
        g_string_append(G.tts_buf, delta);
    for (;;) {
        char *b = G.tts_buf->str;
        gsize cut = 0;
        for (gsize i = 0; b[i]; i++) {
            if ((b[i] == '.' || b[i] == '!' || b[i] == '?' || b[i] == '\n') && i >= 12 &&
                (b[i + 1] == ' ' || b[i + 1] == '\n' || b[i + 1] == '\r' || b[i + 1] == '"' || b[i + 1] == '\'' || b[i + 1] == '\0')) {
                cut = i + 1;
                break;
            }
        }
        if (!cut)
            break;
        gchar *s = g_strndup(b, cut);
        g_string_erase(G.tts_buf, 0, cut);
        tts_push(s);
        g_free(s);
    }
    if (flush && G.tts_buf->len) {
        tts_push(G.tts_buf->str);
        g_string_truncate(G.tts_buf, 0);
    }
}

/* --------------------------------------------------------- sending a turn */
static void begin_llm(gboolean voice) {
    G.cur_label = add_bubble(2, "...", FALSE);
    if (G.cur_text)
        g_string_free(G.cur_text, TRUE);
    G.cur_text = g_string_new(NULL);
    G.vis_emitted = 0;
    G.busy = 1;
    G.streaming = 1;
    G.agent_wait = 0;
    G.from_voice = voice;
    G.phase = PH_THINK;
    update_send_btn();
    g_atomic_int_set(&cap_gate, 1);
    Req *r = g_new0(Req, 1);
    cfg_snapshot(&r->cfg);
    const char *suffix = G.hooks.system_suffix ? G.hooks.system_suffix(G.hooks.ud) : NULL;
    r->n = (int)G.hist->len + 1;
    r->m = g_new0(Msg, r->n);
    r->gen = G.gen;
    r->m[0].role = 0;
    r->m[0].text = g_strdup_printf("%s%s%s", r->cfg.system_prompt[0] ? r->cfg.system_prompt : "You are a helpful assistant.",
                                   suffix && *suffix ? "\n\n" : "", suffix && *suffix ? suffix : "");
    for (guint i = 0; i < G.hist->len; i++) {
        Msg *s = g_ptr_array_index(G.hist, i);
        r->m[i + 1].role = s->role;
        r->m[i + 1].text = g_strdup(s->text);
    }
    g_async_queue_push(llm_q, r);
    g_idle_add(scroll_down, NULL);
}
static int g_engine_off;    /* 1 = the host stopped the AI: no models loaded, no turns */
static void start_turn(const char *user_text, gboolean voice) {
    if (g_atomic_int_get(&g_engine_off)) {
        add_bubble(1, user_text, voice);
        add_bubble(3, "The AI is stopped. Press Start on the AI page to use it.", FALSE);
        return;
    }
    if (G.hooks.on_user_turn) G.hooks.on_user_turn(G.hooks.ud);
    hist_add(1, user_text);
    add_bubble(1, user_text, voice);
    /* simple everyday commands ("open a new tab", "search for ...") run directly, no model needed */
    if (G.hooks.on_command && G.hooks.on_command(user_text, G.hooks.ud)) {
        g_idle_add(scroll_down, NULL);
        return;
    }
    begin_llm(voice);
}
static void do_stop(void) {
    g_atomic_int_set(&llm_stop, 1);
    G.gen++;
    if (G.streaming && G.cur_text && G.cur_text->len)
        hist_add(2, G.cur_text->str);
    else if (G.streaming && G.cur_label)
        gtk_label_set_text(GTK_LABEL(G.cur_label), "(stopped)");
    if (G.agent_wait && G.hooks.on_stop)
        G.hooks.on_stop(G.hooks.ud);
    else if (G.streaming && G.hooks.on_stop)
        G.hooks.on_stop(G.hooks.ud);
    G.streaming = 0;
    G.agent_wait = 0;
    tts_clear();
    G.busy = 0;
    G.phase = PH_IDLE;
    update_send_btn();
    g_atomic_int_set(&cap_gate, 0);
}
static void send_clicked(void) {
    if (G.busy || tts_active()) {
        do_stop();
        return;
    }
    GtkTextBuffer *b = gtk_text_view_get_buffer(GTK_TEXT_VIEW(G.entry));
    GtkTextIter s, e;
    gtk_text_buffer_get_bounds(b, &s, &e);
    gchar *t = g_strstrip(gtk_text_buffer_get_text(b, &s, &e, FALSE));
    if (*t) {
        gtk_text_buffer_set_text(b, "", -1);
        start_turn(t, FALSE);
    }
    g_free(t);
}
static gboolean on_entry_key(GtkWidget *w, GdkEventKey *e, gpointer d) {
    (void)w;
    (void)d;
    if ((e->keyval == GDK_KEY_Return || e->keyval == GDK_KEY_KP_Enter) && !(e->state & GDK_SHIFT_MASK)) {
        send_clicked();
        return TRUE;
    }
    return FALSE;
}
static void show_visible(gboolean final) {
    gchar *vis = voice_strip_actions(G.cur_text->str);
    gboolean has_act = strstr(G.cur_text->str, ACT_MARK) != NULL;
    gchar *shown = (*vis) ? g_strdup(vis) : g_strdup(final ? (has_act ? "(working...)" : "(no reply)") : (has_act ? "(working...)" : "..."));
    gtk_label_set_text(GTK_LABEL(G.cur_label), shown);
    g_free(shown);
    gsize vl = strlen(vis);
    if (vl > G.vis_emitted) {
        gchar *delta = g_strndup(vis + G.vis_emitted, vl - G.vis_emitted);
        tts_feed(delta, FALSE);
        g_free(delta);
        G.vis_emitted = vl;
    }
    g_free(vis);
}
static gboolean ui_tokens(gpointer d) {
    TokMsg *t = d;
    if (!G.dead && t->gen == G.gen && G.streaming && G.cur_label) {
        g_string_append(G.cur_text, t->text);
        show_visible(FALSE);
        g_idle_add(scroll_down, NULL);
    }
    g_free(t->text);
    g_free(t);
    return FALSE;
}
static gboolean ui_done(gpointer d) {
    guint gen = GPOINTER_TO_UINT(d);
    if (G.dead || gen != G.gen || !G.streaming)
        return FALSE;
    G.streaming = 0;
    show_visible(TRUE);
    if (G.cur_text->len)
        hist_add(2, G.cur_text->str);
    tts_feed(NULL, TRUE);
    if (G.cur_text->len && G.hooks.on_reply && strstr(G.cur_text->str, ACT_MARK)) {
        if (G.hooks.on_reply(G.cur_text->str, G.gen, G.hooks.ud)) {
            G.agent_wait = 1;
            return FALSE;
        } /* stay busy until the host reports back */
    }
    G.busy = 0;
    update_send_btn();
    if (G.phase == PH_THINK)
        G.phase = PH_IDLE;
    maybe_ungate();
    return FALSE;
}
static gboolean ui_user_utterance(gpointer d) {
    gchar *t = d;
    if (G.dead) {
        g_free(t);
        return FALSE;
    }
    if (t && *t) {
        gtk_label_set_text(GTK_LABEL(G.heard_lbl), t);
        Cfg c;
        cfg_snapshot(&c);
        if (c.talk_to_type) {
            GtkTextBuffer *b = gtk_text_view_get_buffer(GTK_TEXT_VIEW(G.entry));
            GtkTextIter end;
            gtk_text_buffer_get_end_iter(b, &end);
            if (gtk_text_buffer_get_char_count(b) > 0)
                gtk_text_buffer_insert(b, &end, " ", 1);
            gtk_text_buffer_insert(b, &end, t, -1);
            gtk_widget_grab_focus(G.entry);
            G.phase = PH_IDLE;
            g_atomic_int_set(&cap_gate, 0);
        } else {
            if (G.busy) {
                g_free(t);
                g_atomic_int_set(&cap_gate, 0);
                return FALSE;
            }
            start_turn(t, TRUE);
        }
    } else {
        G.phase = PH_IDLE;
        g_atomic_int_set(&cap_gate, 0);
    }
    g_free(t);
    return FALSE;
}

/* ------------------------------------------------------------ LLM thread */
typedef struct {
    guint gen;
    GString *buf;
    gint64 last;
    int thinking;
} TokCtx;
static void flush_tokens(TokCtx *c) {
    if (!c->buf->len)
        return;
    TokMsg *t = g_new0(TokMsg, 1);
    t->gen = c->gen;
    t->text = g_strdup(c->buf->str);
    g_string_truncate(c->buf, 0);
    c->last = g_get_monotonic_time();
    g_idle_add(ui_tokens, t);
}
static void tok_cb(int kind, const char *s, gpointer ud) {
    TokCtx *c = ud;
    if (kind == 1) {
        if (!c->thinking) {
            c->thinking = 1;
            post_status("Assistant is thinking...");
        }
        return;
    }
    g_string_append(c->buf, s);
    if (g_get_monotonic_time() - c->last > 40000)
        flush_tokens(c);
}
static gpointer llm_thread(gpointer d) {
    (void)d;
    for (;;) {
        Req *r = g_async_queue_pop(llm_q);
        if (!r || r == QUEUE_QUIT)
            break;
        g_atomic_int_set(&llm_stop, 0);
        TokCtx tc = {r->gen, g_string_new(NULL), g_get_monotonic_time(), 0};
        g_mutex_lock(&g_llm_lock);
        g_llm->chat(&r->cfg, r->m, r->n, tok_cb, &tc, &llm_stop);
        g_mutex_unlock(&g_llm_lock);
        flush_tokens(&tc);
        g_idle_add(ui_done, GUINT_TO_POINTER(r->gen));
        g_string_free(tc.buf, TRUE);
        for (int i = 0; i < r->n; i++)
            g_free(r->m[i].text);
        g_free(r->m);
        g_free(r);
    }
    return NULL;
}

/* ------------------------------------------------------------ STT thread */
static gboolean junk_transcript(const char *t) {
    gchar *s = g_strstrip(g_strdup(t));
    gsize n = strlen(s);
    gboolean junk = !n || (s[0] == '[' && s[n - 1] == ']') || (s[0] == '(' && s[n - 1] == ')' && !g_str_has_prefix(s, "(stub"));
    g_free(s);
    return junk;
}
static gpointer stt_thread(gpointer d) {
    (void)d;
    for (;;) {
        GArray *seg = g_async_queue_pop(stt_q);
        if (!seg || seg == QUEUE_QUIT)
            break;
        post_phase(PH_STT);
        Cfg c;
        cfg_snapshot(&c);
        g_mutex_lock(&g_stt_lock);
        gchar *text = g_stt->transcribe(&c, (float *)seg->data, (int)seg->len);
        g_mutex_unlock(&g_stt_lock);
        g_array_free(seg, TRUE);
        if (text && !junk_transcript(text))
            g_idle_add(ui_user_utterance, g_strstrip(text));
        else {
            g_free(text);
            g_idle_add(ui_user_utterance, g_strdup(""));
        }
    }
    return NULL;
}

/* ----------------------------------------------------------- capture + VAD */
static gboolean idle_set_vad(gpointer d) {
    double v = *(double *)d;
    g_free(d);
    if (!G.dead) {
        G.updating++;
        gtk_range_set_value(GTK_RANGE(G.s_vad), v);
        G.updating--;
    }
    return FALSE;
}
static float *load_wav(const char *path, int *n) {
    gchar *data = NULL;
    gsize len = 0;
    if (!g_file_get_contents(path, &data, &len, NULL) || len < 44)
        return NULL;
    gsize pos = 12;
    while (pos + 8 <= len) {
        guint32 sz;
        memcpy(&sz, data + pos + 4, 4);
        if (memcmp(data + pos, "data", 4) == 0) {
            gsize avail = MIN((gsize)sz, len - pos - 8);
            *n = (int)(avail / 2);
            float *f = g_new(float, *n + 1);
            for (int i = 0; i < *n; i++) {
                gint16 s;
                memcpy(&s, data + pos + 8 + i * 2, 2);
                f[i] = s / 32768.0f;
            }
            g_free(data);
            return f;
        }
        pos += 8 + sz + (sz & 1);
    }
    g_free(data);
    return NULL;
}
static gpointer capture_thread(gpointer d) {
    (void)d;
    pa_simple *pa = NULL;
    float *wav = NULL;
    int wav_n = 0, wav_pos = 0;
    if (g_wav_path) {
        wav = load_wav(g_wav_path, &wav_n);
        if (!wav)
            post_status("Cannot read %s (need 16 kHz mono 16-bit wav)", g_wav_path);
    }
    GArray *seg = g_array_new(FALSE, FALSE, sizeof(float)), *pre = g_array_new(FALSE, FALSE, sizeof(float));
    int in_speech = 0, seg_ptt = 0, silence_ms = 0;
    float buf[CHUNK];
    double calib_sum = 0;
    int calib_n = 0;

    while (g_atomic_int_get(&cap_run)) {
        int calib = g_atomic_int_get(&cap_calib);
        int want_listen = calib || (!g_atomic_int_get(&cap_gate) && (g_atomic_int_get(&cap_enabled) || g_atomic_int_get(&cap_ptt)));

        /* the microphone stream is open only while actually listening */
        if (!wav) {
            if (!want_listen) {
                if (pa) {
                    pa_simple_free(pa);
                    pa = NULL;
                }
                in_speech = 0;
                g_array_set_size(seg, 0);
                g_array_set_size(pre, 0);
                g_atomic_int_set(&cap_speech, 0);
                cap_db = -90.0f;
                g_usleep(30000);
                continue;
            }
            if (!pa) {
                pa_sample_spec ss = {PA_SAMPLE_FLOAT32LE, SAMPLE_RATE, 1};
                int err = 0;
                pa_buffer_attr ba = {(uint32_t)-1, 0, 0, 0, CHUNK * 4};
                pa = pa_simple_new(NULL, "ACDS Browser", PA_STREAM_RECORD, NULL, "microphone", &ss, NULL, &ba, &err);
                if (!pa) {
                    post_status("No audio input: %s", pa_strerror(err));
                    g_atomic_int_set(&cap_calib, 0);
                    g_usleep(500000);
                    continue;
                }
            }
            int err;
            if (pa_simple_read(pa, buf, sizeof buf, &err) < 0) {
                post_status("Audio read failed: %s", pa_strerror(err));
                pa_simple_free(pa);
                pa = NULL;
                g_usleep(500000);
                continue;
            }
        } else {
            if (!want_listen) {
                in_speech = 0;
                g_array_set_size(seg, 0);
                g_array_set_size(pre, 0);
                g_atomic_int_set(&cap_speech, 0);
                cap_db = -90.0f;
                g_usleep(30000);
                continue;
            }
            g_usleep(CHUNK * 1000000L / SAMPLE_RATE);
            for (int i = 0; i < CHUNK; i++)
                buf[i] = wav_pos + i < wav_n ? wav[wav_pos + i] : 0;
            wav_pos += CHUNK;
            if (wav_pos > wav_n + SAMPLE_RATE * 20)
                wav_pos = 0;
        }

        double e = 0;
        for (int i = 0; i < CHUNK; i++)
            e += buf[i] * buf[i];
        float db = 10.0f * log10f((float)(e / CHUNK) + 1e-10f);
        cap_db = db;
        int thr10 = g_atomic_int_get(&a_vad_db10);
        float thr = thr10 / 10.0f;

        if (calib) {
            calib_sum += db;
            calib_n++;
            if (calib_n >= 50) {
                double floor_db = calib_sum / calib_n, *v = g_new(double, 1);
                *v = CLAMP(floor_db + 12.0, -60.0, -15.0);
                post_status("Noise floor %.0f dB; threshold set to %.0f dB", floor_db, *v);
                g_atomic_int_set(&a_vad_db10, (int)lround(*v * 10));
                g_idle_add(idle_set_vad, v);
                g_atomic_int_set(&cap_calib, 0);
                calib_sum = 0;
                calib_n = 0;
            }
            continue;
        }
        int ptt = g_atomic_int_get(&cap_ptt), loud = db > thr;
        if (!in_speech) {
            g_array_append_vals(pre, buf, CHUNK);
            if ((int)pre->len > CHUNK * 10)
                g_array_remove_range(pre, 0, pre->len - CHUNK * 10);
            if (loud || ptt) {
                in_speech = 1;
                seg_ptt = ptt;
                silence_ms = 0;
                g_array_set_size(seg, 0);
                g_array_append_vals(seg, pre->data, pre->len);
                g_array_set_size(pre, 0);
            }
        } else {
            g_array_append_vals(seg, buf, CHUNK);
            if (seg_ptt) {
                if (!ptt)
                    silence_ms = 1 << 30;
            } else if (loud)
                silence_ms = 0;
            else
                silence_ms += 30;
            int end = silence_ms >= (seg_ptt ? 1 : g_atomic_int_get(&a_silence_ms)) || (int)seg->len > SAMPLE_RATE * MAX_SEG_S;
            if (end) {
                int speech_ms = (int)(seg->len * 1000 / SAMPLE_RATE) - (silence_ms < (1 << 29) ? silence_ms : 0);
                in_speech = 0;
                if (speech_ms >= 250 || seg_ptt) {
                    GArray *out = g_array_new(FALSE, FALSE, sizeof(float));
                    g_array_append_vals(out, seg->data, seg->len);
                    g_atomic_int_set(&cap_gate, 1);
                    g_async_queue_push(stt_q, out);
                }
                g_array_set_size(seg, 0);
            }
        }
        g_atomic_int_set(&cap_speech, in_speech);
    }
    if (pa)
        pa_simple_free(pa);
    g_free(wav);
    g_array_free(seg, TRUE);
    g_array_free(pre, TRUE);
    return NULL;
}

/* ------------------------------------------------------------ model loading */
typedef struct {
    Cfg cfg;
    gboolean off;      /* unload everything and stay stopped */
} LoadJob;
static gboolean idle_loaded(gpointer d) {
    gchar *info = d;
    if (!G.dead) {
        g_strlcpy(G.backend_info, info, sizeof G.backend_info);
        gtk_label_set_text(GTK_LABEL(G.status), info);
        if (G.phase == PH_LOAD)
            G.phase = PH_IDLE;
    }
    g_free(info);
    return FALSE;
}
static gpointer load_thread(gpointer d) {
    LoadJob *j = d;
    char err[512] G_GNUC_UNUSED = "";
    gchar *sinfo, *linfo;
    g_mutex_lock(&g_stt_lock);
    g_mutex_lock(&g_llm_lock);
    g_stt->unload();
    g_llm->unload();
    g_stt = &stt_stub;
    g_llm = &llm_stub;
    if (j->off) {
        g_mutex_unlock(&g_llm_lock);
        g_mutex_unlock(&g_stt_lock);
        g_idle_add(idle_loaded, g_strdup("AI stopped (models unloaded)"));
        g_free(j);
        return NULL;
    }
#ifdef USE_WHISPER
    if (j->cfg.whisper_model[0]) {
        post_status("Loading whisper model...");
        if (stt_whisper.load(&j->cfg, err, sizeof err)) {
            gchar *bn = g_path_get_basename(j->cfg.whisper_model);
            g_stt = &stt_whisper;
            sinfo = g_strdup_printf("STT whisper.cpp (%s)", bn);
            g_free(bn);
        } else
            sinfo = g_strdup_printf("STT stub - %s", err);
    } else
        sinfo = g_strdup("STT stub (no whisper model set)");
#else
    sinfo = g_strdup("STT stub (built without -DUSE_WHISPER)");
#endif
    if (j->cfg.llm_cmd[0]) {
        if (llm_cmd.load(&j->cfg, err, sizeof err)) {
            g_llm = &llm_cmd;
            linfo = g_strdup_printf("AI: external command");
        } else
            linfo = g_strdup_printf("AI stub - %s", err);
    } else
#ifdef USE_LLAMA
        if (j->cfg.llama_model[0]) {
        post_status("Loading language model (this can take a while)...");
        if (llm_llama.load(&j->cfg, err, sizeof err)) {
            gchar *bn = g_path_get_basename(j->cfg.llama_model);
            g_llm = &llm_llama;
            gchar *ti = llama_be_info();
            linfo = g_strdup_printf("LLM llama.cpp (%s) [%s]", bn, ti);
            g_free(ti);
            g_free(bn);
        } else
            linfo = g_strdup_printf("LLM stub - %s", err);
    } else
        linfo = g_strdup("LLM stub (no model or command set - see Settings)");
#else
        linfo = g_strdup("LLM stub (no AI command set; built without -DUSE_LLAMA)");
#endif
    g_mutex_unlock(&g_llm_lock);
    g_mutex_unlock(&g_stt_lock);
    g_idle_add(idle_loaded, g_strdup_printf("%s  |  %s", sinfo, linfo));
    g_free(sinfo);
    g_free(linfo);
    g_free(j);
    return NULL;
}
static void start_loading(void) {
    LoadJob *j = g_new0(LoadJob, 1);
    cfg_snapshot(&j->cfg);
    j->off = g_atomic_int_get(&g_engine_off) != 0;
    G.phase = PH_LOAD;
    g_thread_unref(g_thread_new("load", load_thread, j));
}

/* --------------------------------------------------------------- UI glue */
static void apply_css(void) {
    const VoicePalette *p = &G.pal;
    gchar *css = g_strdup_printf(
        ".chat-user { background-color:%s; color:%s; border-radius:12px; padding:6px 10px; }"
        ".chat-ai { background-color:%s; color:%s; border:1px solid %s; border-radius:12px; padding:6px 10px; }"
        ".chat-note { color:%s; font-size:small; font-style:italic; padding:0 6px; }"
        ".chat-who { color:%s; font-size:small; }"
        ".big-mic { padding:6px 12px; border-radius:18px; }"
        ".voice-state { font-weight:bold; color:%s; }"
        ".hud-sub { color:%s; }",
        p->accent, p->text_on_acc, p->view_bg, p->text_fg, p->border, p->text_sub, p->text_sub, p->accent_hover, p->text_sub);
    gtk_css_provider_load_from_data(G.css, css, -1, NULL);
    g_free(css);
}
static gboolean on_draw_meter(GtkWidget *w, cairo_t *cr, gpointer d) {
    (void)d;
    int W = gtk_widget_get_allocated_width(w), H = gtk_widget_get_allocated_height(w);
    float db = cap_db;
    double f = CLAMP((db + 70.0) / 70.0, 0, 1), tf = CLAMP((g_atomic_int_get(&a_vad_db10) / 10.0 + 70.0) / 70.0, 0, 1);
    cairo_set_source_rgba(cr, 0.5, 0.5, 0.5, 0.25);
    cairo_rectangle(cr, 0, 0, W, H);
    cairo_fill(cr);
    if (f >= tf)
        cairo_set_source_rgb(cr, 0.20, 0.78, 0.35);
    else
        cairo_set_source_rgb(cr, 0.55, 0.60, 0.55);
    cairo_rectangle(cr, 0, 0, W * f, H);
    cairo_fill(cr);
    cairo_set_source_rgb(cr, 0.98, 0.52, 0.08);
    cairo_rectangle(cr, W * tf - 1, 0, 2, H);
    cairo_fill(cr);
    return FALSE;
}
static gboolean ui_tick(gpointer d) {
    (void)d;
    if (G.dead)
        return FALSE;
    if (gtk_widget_get_mapped(G.meter))
        gtk_widget_queue_draw(G.meter);
    const char *s;
    switch (G.phase) {
    case PH_LOAD:
        s = "Loading models...";
        break;
    case PH_STT:
        s = "Transcribing...";
        break;
    case PH_THINK:
        s = G.agent_wait ? "Working in the browser..." : "Thinking...";
        break;
    case PH_SPEAK:
        s = "Speaking... (Stop to interrupt)";
        break;
    default:
        if (g_atomic_int_get(&cap_ptt))
            s = "Recording (release to send)";
        else if (!g_atomic_int_get(&cap_enabled))
            s = "Mic muted";
        else
            s = g_atomic_int_get(&cap_speech) ? "Hearing you..." : "Listening (hands-free)...";
    }
    if (G.agent_wait && G.phase == PH_IDLE)
        s = "Working in the browser...";
    gtk_label_set_text(GTK_LABEL(G.state_lbl), s);
    return TRUE;
}
static void on_mic_toggled(GtkToggleButton *b, gpointer d) {
    (void)d;
    int on = gtk_toggle_button_get_active(b);
    g_atomic_int_set(&cap_enabled, on);
    gtk_button_set_label(GTK_BUTTON(b), on ? "Mic ON" : "Mic OFF");
}
static gboolean on_ptt_press(GtkWidget *w, GdkEvent *e, gpointer d) {
    (void)w;
    (void)e;
    (void)d;
    g_atomic_int_set(&cap_ptt, 1);
    return FALSE;
}
static gboolean on_ptt_release(GtkWidget *w, GdkEvent *e, gpointer d) {
    (void)w;
    (void)e;
    (void)d;
    g_atomic_int_set(&cap_ptt, 0);
    return FALSE;
}
static void on_speak_toggled(GtkToggleButton *b, gpointer d) {
    (void)d;
    if (G.updating)
        return;
    g_mutex_lock(&g_cfg_lock);
    g_cfg.tts_on = gtk_toggle_button_get_active(b);
    g_mutex_unlock(&g_cfg_lock);
    if (!g_cfg.tts_on)
        tts_clear();
    cfg_save(&g_cfg);
}
static void on_talk_type_toggled(GtkToggleButton *b, gpointer d) {
    (void)d;
    if (G.updating)
        return;
    int on = gtk_toggle_button_get_active(b);
    g_mutex_lock(&g_cfg_lock);
    g_cfg.talk_to_type = on;
    g_mutex_unlock(&g_cfg_lock);
    gtk_button_set_label(GTK_BUTTON(b), on ? "Talk>Type ON" : "Talk>Type OFF");
    cfg_save(&g_cfg);
}
static void on_clear(GtkButton *b, gpointer d) {
    (void)b;
    (void)d;
    do_stop();
    g_ptr_array_set_size(G.hist, 0);
    GList *l = gtk_container_get_children(GTK_CONTAINER(G.chat_box));
    for (GList *i = l; i; i = i->next)
        gtk_widget_destroy(i->data);
    g_list_free(l);
    G.cur_label = NULL;
    gtk_label_set_text(GTK_LABEL(G.heard_lbl), "");
}
static void on_save_chat(GtkButton *b, gpointer d) {
    (void)b;
    (void)d;
    if (!G.hist->len) {
        gtk_label_set_text(GTK_LABEL(G.status), "Nothing to save yet");
        return;
    }
    gchar *dir = g_build_filename(g_get_user_data_dir(), "acds_voice", NULL);
    g_mkdir_with_parents(dir, 0700);
    time_t now = time(NULL);
    struct tm tm;
    localtime_r(&now, &tm);
    char ts[64];
    strftime(ts, sizeof ts, "chat-%Y%m%d-%H%M%S.md", &tm);
    gchar *path = g_build_filename(dir, ts, NULL);
    GString *o = g_string_new("# ACDS assistant chat\n\n");
    for (guint i = 0; i < G.hist->len; i++) {
        Msg *m = g_ptr_array_index(G.hist, i);
        gchar *vis = m->role == 2 ? voice_strip_actions(m->text) : g_strdup(m->text);
        g_string_append_printf(o, "%s: %s\n\n", m->role == 1 ? "You" : "Assistant", vis);
        g_free(vis);
    }
    g_file_set_contents(path, o->str, o->len, NULL);
    g_chmod(path, 0600);
    gchar *s = g_strdup_printf("Saved %s", path);
    gtk_label_set_text(GTK_LABEL(G.status), s);
    g_free(s);
    g_string_free(o, TRUE);
    g_free(path);
    g_free(dir);
}
static void on_calibrate(GtkButton *b, gpointer d) {
    (void)b;
    (void)d;
    g_atomic_int_set(&cap_calib, 1);
    gtk_label_set_text(GTK_LABEL(G.status), "Stay quiet for 1.5 seconds...");
}
static void read_settings(void) {
    Cfg c;
    cfg_snapshot(&c);
    gchar *w = gtk_file_chooser_get_filename(GTK_FILE_CHOOSER(G.f_whisper)), *l = gtk_file_chooser_get_filename(GTK_FILE_CHOOSER(G.f_llama));
    if (w)
        g_strlcpy(c.whisper_model, w, sizeof c.whisper_model);
    if (l)
        g_strlcpy(c.llama_model, l, sizeof c.llama_model);
    g_free(w);
    g_free(l);
    c.threads = gtk_spin_button_get_value_as_int(GTK_SPIN_BUTTON(G.s_threads));
    c.ngl = gtk_spin_button_get_value_as_int(GTK_SPIN_BUTTON(G.s_ngl));
    c.n_ctx = gtk_spin_button_get_value_as_int(GTK_SPIN_BUTTON(G.s_ctx));
    c.max_tokens = gtk_spin_button_get_value_as_int(GTK_SPIN_BUTTON(G.s_maxtok));
    c.silence_ms = gtk_spin_button_get_value_as_int(GTK_SPIN_BUTTON(G.s_silence));
    c.temp = gtk_range_get_value(GTK_RANGE(G.s_temp));
    c.vad_db = gtk_range_get_value(GTK_RANGE(G.s_vad));
    g_strlcpy(c.language, gtk_entry_get_text(GTK_ENTRY(G.e_lang)), sizeof c.language);
    g_strlcpy(c.tts_cmd, gtk_entry_get_text(GTK_ENTRY(G.e_tts)), sizeof c.tts_cmd);
    g_strlcpy(c.llm_cmd, gtk_entry_get_text(GTK_ENTRY(G.e_llm)), sizeof c.llm_cmd);
    GtkTextIter s, e;
    GtkTextBuffer *tb = gtk_text_view_get_buffer(GTK_TEXT_VIEW(G.t_sys));
    gtk_text_buffer_get_bounds(tb, &s, &e);
    gchar *sp = gtk_text_buffer_get_text(tb, &s, &e, FALSE);
    g_strlcpy(c.system_prompt, sp, sizeof c.system_prompt);
    g_free(sp);
    c.tts_on = gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(G.speak_chk));
    c.talk_to_type = gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(G.talk_type_chk));
    c.think_mode = CLAMP(gtk_combo_box_get_active(GTK_COMBO_BOX(G.c_think)), 0, 2);
    g_mutex_lock(&g_cfg_lock);
    g_cfg = c;
    g_mutex_unlock(&g_cfg_lock);
    g_atomic_int_set(&a_vad_db10, (int)lround(c.vad_db * 10));
    g_atomic_int_set(&a_silence_ms, c.silence_ms);
    cfg_save(&c);
}
static void on_vad_changed(GtkRange *r, gpointer d) {
    (void)d;
    if (!G.updating)
        g_atomic_int_set(&a_vad_db10, (int)lround(gtk_range_get_value(r) * 10));
}
static void on_apply(GtkButton *b, gpointer d) {
    (void)b;
    (void)d;
    if (G.busy || tts_active()) {
        gtk_label_set_text(GTK_LABEL(G.status), "Wait for the assistant to finish (or press Stop) before reloading models");
        return;
    }
    read_settings();
    start_loading();
    gtk_stack_set_visible_child_name(GTK_STACK(G.stack), "main");
}
static void on_open_settings(GtkButton *b, gpointer d) {
    (void)b;
    (void)d;
    gtk_stack_set_visible_child_name(GTK_STACK(G.stack), "settings");
}
static void on_back(GtkButton *b, gpointer d) {
    (void)b;
    (void)d;
    read_settings();
    gtk_stack_set_visible_child_name(GTK_STACK(G.stack), "main");
}
static GtkWidget *row(GtkWidget *box, const char *label, GtkWidget *w) {
    GtkWidget *l = gtk_label_new(label);
    gtk_widget_set_halign(l, GTK_ALIGN_START);
    gtk_label_set_line_wrap(GTK_LABEL(l), TRUE);
    gtk_label_set_xalign(GTK_LABEL(l), 0);
    gtk_style_context_add_class(gtk_widget_get_style_context(l), "hud-sub");
    gtk_box_pack_start(GTK_BOX(box), l, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(box), w, FALSE, FALSE, 0);
    return w;
}
static GtkWidget *spin(double v, double lo, double hi) {
    GtkWidget *s = gtk_spin_button_new_with_range(lo, hi, 1);
    gtk_spin_button_set_value(GTK_SPIN_BUTTON(s), v);
    return s;
}
static GtkWidget *build_settings(void) {
    GtkWidget *page = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4), *sw = gtk_scrolled_window_new(NULL, NULL), *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    gtk_container_set_border_width(GTK_CONTAINER(box), 8);
    GtkWidget *top = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6), *back = gtk_button_new_with_label("< Back");
    g_signal_connect(back, "clicked", G_CALLBACK(on_back), NULL);
    GtkWidget *h = gtk_label_new("Assistant settings");
    gtk_style_context_add_class(gtk_widget_get_style_context(h), "voice-state");
    gtk_box_pack_start(GTK_BOX(top), back, FALSE, FALSE, 4);
    gtk_box_pack_start(GTK_BOX(top), h, FALSE, FALSE, 4);
    gtk_box_pack_start(GTK_BOX(page), top, FALSE, FALSE, 4);
    G.e_llm = row(box, "External AI command (JSON messages on stdin, reply text on stdout). Overrides the local model below.", gtk_entry_new());
    gtk_entry_set_text(GTK_ENTRY(G.e_llm), g_cfg.llm_cmd);
    G.f_whisper = row(box, "Whisper model (ggml .bin)", gtk_file_chooser_button_new("Whisper model", GTK_FILE_CHOOSER_ACTION_OPEN));
    G.f_llama = row(box, "Language model (.gguf)", gtk_file_chooser_button_new("Language model", GTK_FILE_CHOOSER_ACTION_OPEN));
    if (g_cfg.whisper_model[0] && g_file_test(g_cfg.whisper_model, G_FILE_TEST_EXISTS))
        gtk_file_chooser_set_filename(GTK_FILE_CHOOSER(G.f_whisper), g_cfg.whisper_model);
    if (g_cfg.llama_model[0] && g_file_test(g_cfg.llama_model, G_FILE_TEST_EXISTS))
        gtk_file_chooser_set_filename(GTK_FILE_CHOOSER(G.f_llama), g_cfg.llama_model);
    G.s_threads = row(box, "CPU threads", spin(g_cfg.threads, 1, 128));
    G.s_ngl = row(box, "GPU layers (llama)", spin(g_cfg.ngl, 0, 999));
    G.s_ctx = row(box, "Context size (tokens)", spin(g_cfg.n_ctx, 512, 131072));
    G.s_maxtok = row(box, "Max reply tokens", spin(g_cfg.max_tokens, 16, 32768));
    G.c_think = row(box, "Thinking mode: Auto follows the model; Off answers straight away; On lets it reason first. The reasoning itself is never shown or spoken.", gtk_combo_box_text_new());
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(G.c_think), "Auto (the model's own default)");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(G.c_think), "Off (answer directly)");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(G.c_think), "On (reason first)");
    gtk_combo_box_set_active(GTK_COMBO_BOX(G.c_think), g_cfg.think_mode);
    G.s_temp = row(box, "Temperature", gtk_scale_new_with_range(GTK_ORIENTATION_HORIZONTAL, 0, 2, 0.05));
    gtk_range_set_value(GTK_RANGE(G.s_temp), g_cfg.temp);
    G.e_lang = row(box, "Speech language (en, fr, auto...)", gtk_entry_new());
    gtk_entry_set_text(GTK_ENTRY(G.e_lang), g_cfg.language);
    G.s_vad = row(box, "Voice threshold (dB, orange mark on the meter)", gtk_scale_new_with_range(GTK_ORIENTATION_HORIZONTAL, -70, -10, 1));
    gtk_range_set_value(GTK_RANGE(G.s_vad), g_cfg.vad_db);
    g_signal_connect(G.s_vad, "value-changed", G_CALLBACK(on_vad_changed), NULL);
    GtkWidget *cal = gtk_button_new_with_label("Calibrate from room noise");
    g_signal_connect(cal, "clicked", G_CALLBACK(on_calibrate), NULL);
    gtk_box_pack_start(GTK_BOX(box), cal, FALSE, FALSE, 0);
    G.s_silence = row(box, "End of sentence after silence (ms)", spin(g_cfg.silence_ms, 300, 4000));
    G.e_tts = row(box, "Speech command (reply text arrives on stdin)", gtk_entry_new());
    gtk_entry_set_text(GTK_ENTRY(G.e_tts), g_cfg.tts_cmd);
    GtkWidget *sp = gtk_scrolled_window_new(NULL, NULL);
    gtk_widget_set_size_request(sp, -1, 90);
    G.t_sys = gtk_text_view_new();
    gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(G.t_sys), GTK_WRAP_WORD_CHAR);
    gtk_text_buffer_set_text(gtk_text_view_get_buffer(GTK_TEXT_VIEW(G.t_sys)), g_cfg.system_prompt, -1);
    gtk_container_add(GTK_CONTAINER(sp), G.t_sys);
    row(box, "System prompt (the browser adds its tool instructions after this)", sp);
    GtkWidget *ap = gtk_button_new_with_label("Apply and (re)load models");
    g_signal_connect(ap, "clicked", G_CALLBACK(on_apply), NULL);
    gtk_box_pack_start(GTK_BOX(box), ap, FALSE, FALSE, 6);
    gtk_container_add(GTK_CONTAINER(sw), box);
    gtk_box_pack_start(GTK_BOX(page), sw, TRUE, TRUE, 0);
    return page;
}
static GtkWidget *build_main(void) {
    GtkWidget *col = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    GtkWidget *bar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_container_set_border_width(GTK_CONTAINER(bar), 4);
    G.speak_chk = gtk_check_button_new_with_label("Speak");
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(G.speak_chk), g_cfg.tts_on);
    g_signal_connect(G.speak_chk, "toggled", G_CALLBACK(on_speak_toggled), NULL);
    GtkWidget *cl = gtk_button_new_with_label("Clear"), *sv = gtk_button_new_with_label("Save"), *st = gtk_button_new_with_label("Settings");
    g_signal_connect(cl, "clicked", G_CALLBACK(on_clear), NULL);
    g_signal_connect(sv, "clicked", G_CALLBACK(on_save_chat), NULL);
    g_signal_connect(st, "clicked", G_CALLBACK(on_open_settings), NULL);
    gtk_box_pack_start(GTK_BOX(bar), G.speak_chk, FALSE, FALSE, 0);
    gtk_box_pack_end(GTK_BOX(bar), st, FALSE, FALSE, 0);
    gtk_box_pack_end(GTK_BOX(bar), sv, FALSE, FALSE, 0);
    gtk_box_pack_end(GTK_BOX(bar), cl, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(col), bar, FALSE, FALSE, 0);
    G.chat_scroll = gtk_scrolled_window_new(NULL, NULL);
    G.chat_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    gtk_container_add(GTK_CONTAINER(G.chat_scroll), G.chat_box);
    gtk_box_pack_start(GTK_BOX(col), G.chat_scroll, TRUE, TRUE, 0);
    /* voice strip */
    GtkWidget *vp = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    gtk_container_set_border_width(GTK_CONTAINER(vp), 6);
    G.state_lbl = gtk_label_new("Mic muted");
    gtk_style_context_add_class(gtk_widget_get_style_context(G.state_lbl), "voice-state");
    gtk_widget_set_halign(G.state_lbl, GTK_ALIGN_START);
    G.heard_lbl = gtk_label_new("");
    gtk_style_context_add_class(gtk_widget_get_style_context(G.heard_lbl), "hud-sub");
    gtk_label_set_ellipsize(GTK_LABEL(G.heard_lbl), PANGO_ELLIPSIZE_END);
    gtk_widget_set_halign(G.heard_lbl, GTK_ALIGN_START);
    G.meter = gtk_drawing_area_new();
    gtk_widget_set_size_request(G.meter, -1, 8);
    g_signal_connect(G.meter, "draw", G_CALLBACK(on_draw_meter), NULL);
    GtkWidget *br = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    G.mic_btn = gtk_toggle_button_new_with_label("Mic OFF");
    gtk_style_context_add_class(gtk_widget_get_style_context(G.mic_btn), "big-mic");
    g_signal_connect(G.mic_btn, "toggled", G_CALLBACK(on_mic_toggled), NULL);
    G.ptt_btn = gtk_button_new_with_label("Hold to talk");
    gtk_style_context_add_class(gtk_widget_get_style_context(G.ptt_btn), "big-mic");
    g_signal_connect(G.ptt_btn, "button-press-event", G_CALLBACK(on_ptt_press), NULL);
    g_signal_connect(G.ptt_btn, "button-release-event", G_CALLBACK(on_ptt_release), NULL);
    G.talk_type_chk = gtk_toggle_button_new_with_label(g_cfg.talk_to_type ? "Talk>Type ON" : "Talk>Type OFF");
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(G.talk_type_chk), g_cfg.talk_to_type);
    gtk_style_context_add_class(gtk_widget_get_style_context(G.talk_type_chk), "big-mic");
    g_signal_connect(G.talk_type_chk, "toggled", G_CALLBACK(on_talk_type_toggled), NULL);
    gtk_box_pack_start(GTK_BOX(br), G.mic_btn, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(br), G.ptt_btn, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(br), G.talk_type_chk, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(vp), G.state_lbl, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(vp), G.meter, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(vp), br, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(vp), G.heard_lbl, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(col), vp, FALSE, FALSE, 0);
    /* text input */
    GtkWidget *tp = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6), *esw = gtk_scrolled_window_new(NULL, NULL);
    gtk_container_set_border_width(GTK_CONTAINER(tp), 6);
    G.entry = gtk_text_view_new();
    gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(G.entry), GTK_WRAP_WORD_CHAR);
    gtk_widget_set_size_request(esw, -1, 56);
    gtk_container_add(GTK_CONTAINER(esw), G.entry);
    g_signal_connect(G.entry, "key-press-event", G_CALLBACK(on_entry_key), NULL);
    G.send_btn = gtk_button_new_with_label("Send");
    g_signal_connect(G.send_btn, "clicked", G_CALLBACK(send_clicked), NULL);
    gtk_box_pack_start(GTK_BOX(tp), esw, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(tp), G.send_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(col), tp, FALSE, FALSE, 0);
    G.status = gtk_label_new("Starting...");
    gtk_widget_set_halign(G.status, GTK_ALIGN_START);
    gtk_style_context_add_class(gtk_widget_get_style_context(G.status), "hud-sub");
    gtk_widget_set_margin_start(G.status, 8);
    gtk_label_set_ellipsize(GTK_LABEL(G.status), PANGO_ELLIPSIZE_END);
    gtk_box_pack_start(GTK_BOX(col), G.status, FALSE, FALSE, 4);
    return col;
}

/* ------------------------------------------------------------- public API */
GtkWidget *voice_embed_new(const VoiceHooks *hooks, const VoicePalette *pal) {
    if (G.inited)
        return G.root;
    G.inited = 1;
    if (hooks)
        G.hooks = *hooks;
    if (pal)
        G.pal = *pal;
    const char *wp = g_getenv("ACDS_VOICE_WAV");
    if (wp && *wp)
        g_wav_path = wp;
    signal(SIGPIPE, SIG_IGN);
    cfg_load(&g_cfg);
    g_atomic_int_set(&a_vad_db10, (int)lround(g_cfg.vad_db * 10));
    g_atomic_int_set(&a_silence_ms, g_cfg.silence_ms);
    G.hist = g_ptr_array_new_with_free_func(msg_free);
    G.tts_q = g_queue_new();
    G.tts_buf = g_string_new(NULL);
    G.css = gtk_css_provider_new();
    gtk_style_context_add_provider_for_screen(gdk_screen_get_default(), GTK_STYLE_PROVIDER(G.css), GTK_STYLE_PROVIDER_PRIORITY_APPLICATION + 5);
    apply_css();
    stt_q = g_async_queue_new();
    llm_q = g_async_queue_new();
    G.stack = gtk_stack_new();
    gtk_stack_set_transition_type(GTK_STACK(G.stack), GTK_STACK_TRANSITION_TYPE_CROSSFADE);
    gtk_stack_add_named(GTK_STACK(G.stack), build_main(), "main");
    gtk_stack_add_named(GTK_STACK(G.stack), build_settings(), "settings");
    G.root = G.stack;
    g_object_ref_sink(G.root);
    G.t_cap = g_thread_new("voice-capture", capture_thread, NULL);
    G.t_stt = g_thread_new("voice-stt", stt_thread, NULL);
    G.t_llm = g_thread_new("voice-llm", llm_thread, NULL);
    G.tick_id = g_timeout_add(50, ui_tick, NULL);
    start_loading();
    return G.root;
}
void voice_set_palette(const VoicePalette *pal) {
    if (!G.inited || !pal)
        return;
    G.pal = *pal;
    apply_css();
}
void voice_shutdown(void) {
    if (!G.inited || G.dead)
        return;
    G.dead = 1;
    if (G.tick_id)
        g_source_remove(G.tick_id);
    g_atomic_int_set(&cap_run, 0);
    g_atomic_int_set(&llm_stop, 1);
    tts_clear();
    g_async_queue_push(stt_q, QUEUE_QUIT);
    g_async_queue_push(llm_q, QUEUE_QUIT);
    g_thread_join(G.t_cap);
    g_thread_join(G.t_stt);
    g_thread_join(G.t_llm);
    g_mutex_lock(&g_stt_lock);
    g_stt->unload();
    g_mutex_unlock(&g_stt_lock);
    g_mutex_lock(&g_llm_lock);
    g_llm->unload();
    g_mutex_unlock(&g_llm_lock);
}
gboolean voice_busy(void) { return G.inited && !G.dead && (G.busy || tts_active()); }
const char *voice_backend_info(void) { return G.backend_info; }
void voice_set_listening(gboolean on) {
    if (G.inited && !G.dead)
        gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(G.mic_btn), on);
}
gboolean voice_is_listening(void) { return g_atomic_int_get(&cap_enabled) != 0; }
void voice_ptt(gboolean down) { g_atomic_int_set(&cap_ptt, down ? 1 : 0); }
void voice_submit(const char *text, gboolean from_voice) {
    if (!G.inited || G.dead || !text || !*text || G.busy)
        return;
    start_turn(text, from_voice);
}
void voice_inject_result(guint gen, const char *tool_text) {
    if (!G.inited || G.dead || gen != G.gen || !G.agent_wait)
        return;
    G.agent_wait = 0;
    gchar *m = g_strdup_printf("TOOL RESULT:\n%s", tool_text ? tool_text : "(no output)");
    hist_add(1, m);
    g_free(m);
    begin_llm(FALSE);
}
void voice_agent_done(guint gen) {
    if (!G.inited || G.dead || gen != G.gen || !G.agent_wait)
        return;
    G.agent_wait = 0;
    G.busy = 0;
    update_send_btn();
    if (G.phase == PH_THINK)
        G.phase = PH_IDLE;
    maybe_ungate();
}
void voice_note(const char *text) {
    if (!G.inited || G.dead)
        return;
    add_bubble(3, text, FALSE);
    g_idle_add(scroll_down, NULL);
}
void voice_say(const char *text) {
    if (!G.inited || G.dead)
        return;
    add_bubble(2, text, FALSE);
    tts_feed(text, TRUE);
    g_idle_add(scroll_down, NULL);
}
void voice_mic_level(float *db, float *thr_db) {
    if (db) *db = cap_db;
    if (thr_db) *thr_db = g_atomic_int_get(&a_vad_db10) / 10.0f;
}
void voice_set_speak(gboolean on) {
    if (G.inited && !G.dead && G.speak_chk) gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(G.speak_chk), on);
}
gboolean voice_get_speak(void) { return g_cfg.tts_on != 0; }
void voice_set_talk_type(gboolean on) {
    if (G.inited && !G.dead && G.talk_type_chk) gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(G.talk_type_chk), on);
}
void voice_engine_preset(gboolean running) { g_atomic_int_set(&g_engine_off, running ? 0 : 1); }
gboolean voice_engine_running(void) { return !g_atomic_int_get(&g_engine_off); }
void voice_engine_stop(void) {
    if (!G.inited || G.dead || g_atomic_int_get(&g_engine_off)) return;
    if (G.busy || tts_active()) do_stop();
    voice_set_listening(FALSE);
    g_atomic_int_set(&g_engine_off, 1);
    start_loading();
}
void voice_engine_start(void) {
    if (!G.inited || G.dead || !g_atomic_int_get(&g_engine_off)) return;
    g_atomic_int_set(&g_engine_off, 0);
    start_loading();
}
void voice_cancel(void) {
    if (G.inited && !G.dead && (G.busy || tts_active()))
        do_stop();
}
