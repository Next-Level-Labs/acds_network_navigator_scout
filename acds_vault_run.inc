/* acds_vault_run.inc - Ghidra runner, verdict and pipeline (included by acds_vault.c) */

static void argv_add(GPtrArray *a, const char *s) { g_ptr_array_add(a, g_strdup(s)); }

static void add_ro_bind_if(GPtrArray *a, const char *path) {
    if (g_file_test(path, G_FILE_TEST_EXISTS)) { argv_add(a, "--ro-bind"); argv_add(a, path); argv_add(a, path); }
}

/* Build the bwrap command line.  No network, no host home, no host /tmp, no ptrace,
 * read-only system, only <work> is writable.  Untrusted names never reach this: the
 * sample is always called sample.bin inside the sandbox. */
static GPtrArray *build_cmd(const AvConfig *c, const char *work, const char *report, const char *proj, const char *procname,
                            gboolean raw, gboolean sandbox, const char *sample_in_work) {
    GPtrArray *a = g_ptr_array_new_with_free_func(g_free);
    char *ah = g_build_filename(c->ghidra_dir, "support", "analyzeHeadless", NULL);
    char *scripts = g_build_filename(sandbox ? "/work" : work, "scripts", NULL);
    const char *wroot = sandbox ? "/work" : work;
    if (sandbox) {
        argv_add(a, "bwrap");
        argv_add(a, "--unshare-all"); argv_add(a, "--die-with-parent"); argv_add(a, "--new-session");
        argv_add(a, "--cap-drop"); argv_add(a, "ALL");
        argv_add(a, "--ro-bind"); argv_add(a, "/usr"); argv_add(a, "/usr");
        const char *links[] = { "bin", "sbin", "lib", "lib64", NULL };
        for (int i = 0; links[i]; i++) {
            char *h = g_strdup_printf("/%s", links[i]);
            char *tgt = g_file_read_link(h, NULL);
            if (tgt) { argv_add(a, "--symlink"); argv_add(a, tgt); argv_add(a, h); g_free(tgt); }
            else if (g_file_test(h, G_FILE_TEST_IS_DIR)) { argv_add(a, "--ro-bind"); argv_add(a, h); argv_add(a, h); }
            g_free(h);
        }
        add_ro_bind_if(a, "/etc/alternatives");
        add_ro_bind_if(a, "/etc/ld.so.cache");
        GDir *d = g_dir_open("/etc", 0, NULL);
        if (d) { const char *n; while ((n = g_dir_read_name(d))) if (g_str_has_prefix(n, "java-")) { char *p = g_strdup_printf("/etc/%s", n); add_ro_bind_if(a, p); g_free(p); } g_dir_close(d); }
        if (!g_str_has_prefix(c->ghidra_dir, "/usr/")) add_ro_bind_if(a, c->ghidra_dir);
        if (c->java_home && *c->java_home && !g_str_has_prefix(c->java_home, "/usr/")) add_ro_bind_if(a, c->java_home);
        argv_add(a, "--bind"); argv_add(a, work); argv_add(a, "/work");
        { char *hf = g_build_filename(work, "hosts", NULL);
          g_file_set_contents(hf, "127.0.0.1 localhost acds-sandbox\n", -1, NULL);
          argv_add(a, "--ro-bind"); argv_add(a, hf); argv_add(a, "/etc/hosts"); g_free(hf);
          argv_add(a, "--hostname"); argv_add(a, "acds-sandbox"); }
        argv_add(a, "--tmpfs"); argv_add(a, "/tmp");
        argv_add(a, "--proc"); argv_add(a, "/proc"); argv_add(a, "--dev"); argv_add(a, "/dev");
        argv_add(a, "--chdir"); argv_add(a, "/work");
        argv_add(a, "--clearenv");
        argv_add(a, "--setenv"); argv_add(a, "HOME"); argv_add(a, "/work/home");
        argv_add(a, "--setenv"); argv_add(a, "TMPDIR"); argv_add(a, "/tmp");
        argv_add(a, "--setenv"); argv_add(a, "LANG"); argv_add(a, "C.UTF-8");
        char *path = (c->java_home && *c->java_home) ? g_strdup_printf("%s/bin:/usr/bin:/bin", c->java_home) : g_strdup("/usr/bin:/bin");
        argv_add(a, "--setenv"); argv_add(a, "PATH"); argv_add(a, path); g_free(path);
        if (c->java_home && *c->java_home) { argv_add(a, "--setenv"); argv_add(a, "JAVA_HOME"); argv_add(a, c->java_home); }
    }
    argv_add(a, ah);
    char *pr = g_strdup_printf("%s/proj", wroot);
    argv_add(a, pr); g_free(pr);
    argv_add(a, procname);
    argv_add(a, "-import"); argv_add(a, sample_in_work);
    if (raw) { argv_add(a, "-loader"); argv_add(a, "BinaryLoader"); argv_add(a, "-processor"); argv_add(a, "x86:LE:64:default"); }
    argv_add(a, "-scriptPath"); argv_add(a, scripts);
    argv_add(a, "-postScript"); argv_add(a, "AcdsReport.java"); argv_add(a, report);
    argv_add(a, "-analysisTimeoutPerFile"); { char *t = g_strdup_printf("%d", c->timeout_sec > 30 ? c->timeout_sec - 20 : 30); argv_add(a, t); g_free(t); }
    argv_add(a, "-deleteProject");
    g_ptr_array_add(a, NULL);
    g_free(ah); g_free(scripts); (void)proj;
    return a;
}

typedef struct { AvJob *j; gint64 deadline; gboolean done; gboolean timed_out; } Watch;
static gpointer watch_thread(gpointer p) {
    Watch *w = p;
    while (!g_atomic_int_get(&w->done)) {
        if (g_atomic_int_get(&w->j->cancel) || g_get_monotonic_time() > w->deadline) {
            if (!g_atomic_int_get(&w->j->cancel)) w->timed_out = TRUE;
            g_mutex_lock(&w->j->lock);
            if (w->j->proc) g_subprocess_force_exit((GSubprocess *)w->j->proc);
            g_mutex_unlock(&w->j->lock);
            break;
        }
        g_usleep(150000);
    }
    return NULL;
}

/* run one Ghidra analysis of <file>; returns TRUE if the report was produced */
static gboolean run_ghidra_on(AvJob *j, const AvConfig *c, const guint8 *data, gsize len, const char *label, gboolean raw, char **report_json) {
    char *rt = av_runtime_dir();
    if (!rt) { add_find(j, 1, "No private runtime directory available"); return FALSE; }
    char *work = g_strdup_printf("%s/work-%s", rt, j->vault_id);
    g_free(rt);
    char *home = g_build_filename(work, "home", NULL), *scripts = g_build_filename(work, "scripts", NULL), *proj = g_build_filename(work, "proj", NULL);
    g_mkdir_with_parents(home, 0700); g_mkdir_with_parents(scripts, 0700); g_mkdir_with_parents(proj, 0700);
    chmod(work, 0700);
    gboolean ok = FALSE;
    /* the script ships next to the binary / in the source dir / in the data dir */
    const char *cand[] = { NULL, "scripts/AcdsReport.java", "/usr/share/acds_browser/scripts/AcdsReport.java", "/usr/local/share/acds_browser/scripts/AcdsReport.java", NULL };
    char *exe_lnk = g_file_read_link("/proc/self/exe", NULL);
    char *exe_dir = g_path_get_dirname(exe_lnk ? exe_lnk : ".");
    g_free(exe_lnk);
    char *s1 = g_build_filename(exe_dir, "scripts", "AcdsReport.java", NULL);
    char *s2 = g_build_filename(g_get_user_data_dir(), "acds_browser", "scripts", "AcdsReport.java", NULL);
    cand[0] = s1;
    char *src = NULL;
    const char *envs = g_getenv("ACDS_SCRIPTS");
    char *s0 = envs ? g_build_filename(envs, "AcdsReport.java", NULL) : NULL;
    if (s0 && g_file_test(s0, G_FILE_TEST_EXISTS)) src = g_strdup(s0);
    for (int i = 0; !src && i < 4; i++) if (cand[i] && g_file_test(cand[i], G_FILE_TEST_EXISTS)) src = g_strdup(cand[i]);
    if (!src && g_file_test(s2, G_FILE_TEST_EXISTS)) src = g_strdup(s2);
    g_free(s0); g_free(s1); g_free(s2); g_free(exe_dir);
    gchar *sc = NULL; gsize scl = 0;
    if (!src || !g_file_get_contents(src, &sc, &scl, NULL)) {
        add_find(j, 1, "Ghidra report script AcdsReport.java not found (set ACDS_SCRIPTS or install it under scripts/)");
        goto out;
    }
    { char *dst = g_build_filename(scripts, "AcdsReport.java", NULL); g_file_set_contents(dst, sc, scl, NULL); g_free(dst); g_free(sc); }

    char *sample = g_build_filename(work, "sample.bin", NULL);
    { int fd = open(sample, O_WRONLY | O_CREAT | O_EXCL, 0600);        /* 0600: no exec bit anywhere */
      if (fd < 0) { add_find(j, 1, "Could not create sample file in work dir"); g_free(sample); goto out; }
      gsize off = 0; while (off < len) { ssize_t w = write(fd, data + off, len - off); if (w <= 0) break; off += w; } close(fd); }
    g_free(sample);

    gboolean sandbox = av_sandbox_available();
    if (!sandbox && c->require_sandbox) {
        add_find(j, 1, "Ghidra was NOT run: bubblewrap sandbox unavailable and 'require sandbox' is on (install bubblewrap or turn the option off)");
        goto out;
    }
    if (!sandbox) av_job_logf(j, "WARNING: running Ghidra WITHOUT a sandbox");
    else av_job_logf(j, "sandbox: bubblewrap (no network, read-only system, private /tmp, only the work dir is writable)");

    char *rep_host = g_build_filename(work, "report.json", NULL);
    const char *rep_arg = sandbox ? "/work/report.json" : rep_host;
    const char *sam_arg_sb = "/work/sample.bin";
    char *sam_host = g_build_filename(work, "sample.bin", NULL);
    GPtrArray *a = build_cmd(c, work, rep_arg, proj, "acds", raw, sandbox, sandbox ? sam_arg_sb : sam_host);
    GError *err = NULL;
    GSubprocessLauncher *l = g_subprocess_launcher_new(G_SUBPROCESS_FLAGS_STDOUT_PIPE | G_SUBPROCESS_FLAGS_STDERR_MERGE);
    if (!sandbox) {
        g_subprocess_launcher_setenv(l, "HOME", home, TRUE);
        g_subprocess_launcher_unsetenv(l, "JAVA_TOOL_OPTIONS");
    }
    av_job_logf(j, "ghidra: analysing %s (%zu bytes)%s", label, len, raw ? " as raw x86-64 code" : "");
    GSubprocess *proc = g_subprocess_launcher_spawnv(l, (const gchar * const *)a->pdata, &err);
    g_object_unref(l);
    if (!proc) {
        add_find(j, 1, "Could not start Ghidra: %s", err ? err->message : "?"); g_clear_error(&err);
        g_ptr_array_free(a, TRUE); g_free(rep_host); g_free(sam_host); goto out;
    }
    g_mutex_lock(&j->lock); j->proc = proc; g_mutex_unlock(&j->lock);
    Watch w = { j, g_get_monotonic_time() + (gint64)c->timeout_sec * G_USEC_PER_SEC, FALSE, FALSE };
    GThread *wt = g_thread_new("av-watch", watch_thread, &w);
    GDataInputStream *in = g_data_input_stream_new(g_subprocess_get_stdout_pipe(proc));
    gchar *line; gsize ll;
    while ((line = g_data_input_stream_read_line(in, &ll, NULL, NULL))) {
        if (ll > 500) line[500] = 0;
        for (char *q = line; *q; q++) if ((guchar)*q < 0x20 && *q != '\t') *q = ' ';
        av_job_logf(j, "ghidra> %s", line);
        g_free(line);
    }
    g_object_unref(in);
    g_subprocess_wait(proc, NULL, NULL);
    g_atomic_int_set(&w.done, 1); g_thread_join(wt);
    g_mutex_lock(&j->lock); j->proc = NULL; g_mutex_unlock(&j->lock);
    int st = g_subprocess_get_if_exited(proc) ? g_subprocess_get_exit_status(proc) : -1;
    g_object_unref(proc);
    if (g_atomic_int_get(&j->cancel)) { av_job_logf(j, "ghidra: cancelled"); }
    else if (w.timed_out) add_find(j, 1, "Ghidra timed out after %d s: analysis incomplete", c->timeout_sec);
    else if (st != 0) av_job_logf(j, "ghidra: exit status %d", st);
    gchar *rj = NULL; gsize rl = 0;
    if (g_file_get_contents(rep_host, &rj, &rl, NULL) && rl) { *report_json = rj; ok = TRUE; }
    else if (!g_atomic_int_get(&j->cancel) && !w.timed_out) add_find(j, 1, "Ghidra produced no report (see console log)");
    g_ptr_array_free(a, TRUE); g_free(rep_host); g_free(sam_host);
out:
    wipe_tree(work);
    g_free(work); g_free(home); g_free(scripts); g_free(proj); g_free(src);
    return ok;
}

static const char *jstr(JsonObject *o, const char *k) { return json_object_has_member(o, k) ? json_object_get_string_member(o, k) : NULL; }

/* Turn one Ghidra report into findings */
static void interpret_report(AvJob *j, const char *json, const char *label) {
    JsonParser *p = json_parser_new();
    if (!json_parser_load_from_data(p, json, -1, NULL)) { add_find(j, 1, "Ghidra report for %s could not be parsed", label); g_object_unref(p); return; }
    JsonNode *rn = json_parser_get_root(p);
    if (!rn || !JSON_NODE_HOLDS_OBJECT(rn)) { g_object_unref(p); return; }
    JsonObject *r = json_node_get_object(rn);
    JsonObject *fo = json_object_has_member(r, "functions") ? json_object_get_object_member(r, "functions") : NULL;
    add_find(j, 0, "Ghidra [%s]: %s, %s, %d functions", label, jstr(r, "format") ? jstr(r, "format") : "?", jstr(r, "language") ? jstr(r, "language") : "?",
             fo ? (int)json_object_get_int_member(fo, "total") : 0);
    int hard = 0; gboolean has_gets = FALSE, has_exec = FALSE;
    GString *unsafe_names = g_string_new(NULL);
    if (json_object_has_member(r, "unsafe_calls")) {
        JsonObject *u = json_object_get_object_member(r, "unsafe_calls");
        GList *mem = json_object_get_members(u);
        for (GList *m = mem; m; m = m->next) {
            const char *fn = m->data;
            JsonArray *ar = json_object_get_array_member(u, fn);
            guint cnt = ar ? json_array_get_length(ar) : 0;
            gboolean h = !g_ascii_strcasecmp(fn, "strcpy") || !g_ascii_strcasecmp(fn, "strcat") || !g_ascii_strcasecmp(fn, "sprintf") || !g_ascii_strcasecmp(fn, "vsprintf") ||
                         !g_ascii_strcasecmp(fn, "gets") || !g_ascii_strcasecmp(fn, "stpcpy") || !g_ascii_strncasecmp(fn, "lstrcpy", 7) || !g_ascii_strcasecmp(fn, "wcscpy") || !g_ascii_strcasecmp(fn, "wcscat");
            if (!g_ascii_strcasecmp(fn, "gets")) has_gets = TRUE;
            if (h) { hard += cnt; g_string_append_printf(unsafe_names, "%s%s x%u", unsafe_names->len ? ", " : "", fn, cnt); }
            if (!g_ascii_strcasecmp(fn, "system") || !g_ascii_strcasecmp(fn, "popen")) has_exec = TRUE;
            if (ar && cnt) {
                const char *first = json_array_get_string_element(ar, 0);
                if (h) add_find(j, !g_ascii_strcasecmp(fn, "gets") ? 2 : 1, "Unbounded %s() called in %s%s", fn, first ? first : "?", cnt > 1 ? " (and more)" : "");
            }
        }
        g_list_free(mem);
    }
    if (hard) add_find(j, has_gets ? 2 : 1, "Possible buffer overflow: %d call(s) to unbounded copy functions (%s). Ghidra shows the call, not whether input is attacker-controlled", hard, unsafe_names->str);
    g_string_free(unsafe_names, TRUE);
    if (hard && has_exec) add_find(j, 2, "Unsafe copies AND command execution (system/popen) in the same program: classic exploitable pattern");
    if (json_object_has_member(r, "api_categories")) {
        JsonObject *u = json_object_get_object_member(r, "api_categories");
        GList *mem = json_object_get_members(u);
        gboolean net = FALSE, proc = FALSE, inj = FALSE, pers = FALSE, anti = FALSE, crypt = FALSE, del = FALSE;
        for (GList *m = mem; m; m = m->next) {
            const char *cat = m->data; JsonArray *ar = json_object_get_array_member(u, cat);
            GString *names = g_string_new(NULL);
            for (guint i = 0; ar && i < json_array_get_length(ar) && i < 8; i++) g_string_append_printf(names, "%s%s", i ? ", " : "", json_array_get_string_element(ar, i));
            if (!strcmp(cat, "network")) net = TRUE; else if (!strcmp(cat, "process")) proc = TRUE; else if (!strcmp(cat, "injection")) inj = TRUE;
            else if (!strcmp(cat, "persistence")) pers = TRUE; else if (!strcmp(cat, "anti_analysis")) anti = TRUE; else if (!strcmp(cat, "crypto")) crypt = TRUE; else if (!strcmp(cat, "file_destroy")) del = TRUE;
            add_find(j, 0, "Ghidra imports (%s): %s", cat, names->str);
            g_string_free(names, TRUE);
        }
        g_list_free(mem);
        if (net && proc) add_find(j, 1, "Program both talks to the network and starts processes");
        if (inj) add_find(j, 1, "Uses memory/process manipulation APIs (injection-class, also used by loaders)");
        if (inj && net && proc) add_find(j, 2, "Network + process creation + memory manipulation together: typical dropper/loader behaviour");
        if (anti) add_find(j, 1, "Checks for debuggers (anti-analysis behaviour)");
        if (pers) add_find(j, 1, "Touches persistence/permission APIs (registry run keys, services, chmod)");
        if (crypt && del) add_find(j, 1, "Crypto APIs together with file deletion (ransomware-like combination)");
    }
    if (json_object_has_member(r, "rwx_blocks") && json_object_get_int_member(r, "rwx_blocks") > 0)
        add_find(j, 1, "%d memory block(s) are writable AND executable (self-modifying/unpacking code)", (int)json_object_get_int_member(r, "rwx_blocks"));
    if (json_object_has_member(r, "blocks")) {
        JsonArray *b = json_object_get_array_member(r, "blocks");
        for (guint i = 0; b && i < json_array_get_length(b); i++) {
            JsonObject *bo = json_array_get_object_element(b, i);
            if (json_object_has_member(bo, "entropy") && !json_object_get_null_member(bo, "entropy") && json_object_get_double_member(bo, "entropy") > 7.2 &&
                json_object_get_boolean_member(bo, "x") && json_object_get_int_member(bo, "size") > 4096)
                add_find(j, 1, "Executable section '%s' has entropy %.2f: packed or encrypted code", jstr(bo, "name"), json_object_get_double_member(bo, "entropy"));
        }
    }
    if (json_object_has_member(r, "strings")) {
        JsonArray *s = json_object_get_array_member(r, "strings");
        for (guint i = 0; s && i < json_array_get_length(s) && i < 6; i++) add_find(j, 0, "Interesting string: %s", json_array_get_string_element(s, i));
    }
    if (json_object_has_member(r, "decompiled")) {
        JsonArray *dc = json_object_get_array_member(r, "decompiled");
        for (guint i = 0; dc && i < json_array_get_length(dc); i++) {
            JsonObject *o = json_array_get_object_element(dc, i);
            av_job_logf(j, "---- decompiled %s @ %s ----\n%s", jstr(o, "function"), jstr(o, "address"), jstr(o, "code"));
        }
    }
    g_object_unref(p);
}

static void finalize_verdict(AvJob *j) {
    int worst = -1, warn = 0, dang = 0, nfind = 0;
    for (guint i = 0; i < j->findings->len; i++) {
        AvFinding *f = j->findings->pdata[i];
        if (f->sev > worst) worst = f->sev;
        if (f->sev == 2) dang++; else if (f->sev == 1) warn++;
        nfind++;
    }
    AvVerdict v = AV_V_CLEAN;
    if (worst == 2) v = AV_V_DANGEROUS; else if (worst == 1) v = AV_V_SUSPICIOUS;
    else if (j->detected && (strstr(j->detected, "executable") || strstr(j->detected, "script") || strstr(j->detected, "Java"))) v = AV_V_INFO;
    else if (worst == 0) v = AV_V_INFO;
    /* if nothing could be run on an executable we say so instead of 'clean' */
    gboolean exec = j->detected && (strstr(j->detected, "executable"));
    if (exec && !j->ghidra_ok && v < AV_V_DANGEROUS) { v = AV_V_ERROR; add_find(j, 1, "Executable could not be analysed by Ghidra: treat as UNTRUSTED"); }
    j->verdict = v;
    /* human headline: worst finding first */
    const char *head = NULL;
    for (int sev = 2; sev >= 0 && !head; sev--)
        for (guint i = 0; i < j->findings->len; i++) { AvFinding *f = j->findings->pdata[i]; if (f->sev == sev) { head = f->text; break; } }
    g_free(j->summary);
    switch (v) {
    case AV_V_DANGEROUS: j->summary = g_strdup_printf("VERY DANGEROUS: %s%s", head ? head : "", dang > 1 ? " (+ more)" : ""); break;
    case AV_V_SUSPICIOUS: j->summary = g_strdup_printf("Suspicious: %s%s", head ? head : "", warn > 1 ? " (+ more)" : ""); break;
    case AV_V_ERROR: j->summary = g_strdup_printf("Could not be fully inspected: %s", head ? head : "see log"); break;
    case AV_V_INFO:
        if (exec && j->ghidra_ok) j->summary = g_strdup_printf("%s analysed by Ghidra: no dangerous patterns found. It is still a program, so it is never auto-trusted", j->detected);
        else j->summary = g_strdup_printf("%s%s%s", j->detected ? j->detected : "File", head ? ": " : "", head ? head : "");
        break;
    default: j->summary = g_strdup_printf("Nothing found: %s, %s", j->detected ? j->detected : "file", "no engine raised a finding"); break;
    }
    (void)nfind;
}

static GString *report_text(AvJob *j) {
    GString *s = g_string_new(NULL);
    g_string_append_printf(s, "ACDS DOWNLOAD REPORT\n====================\nfile      : %s\nfrom      : %s\nurl       : %s\nsize      : %" G_GINT64_FORMAT "\nsha256    : %s\ncontent   : %s\nname says : %s\nVERDICT   : %s\nsummary   : %s\n\nFINDINGS\n--------\n",
                           j->name, j->host, j->url, j->size, j->sha256, j->detected ? j->detected : "?", j->claimed ? j->claimed : "?", av_verdict_name(j->verdict), j->summary);
    for (int sev = 2; sev >= 0; sev--)
        for (guint i = 0; i < j->findings->len; i++) { AvFinding *f = j->findings->pdata[i]; if (f->sev == sev) g_string_append_printf(s, "[%s] %s\n", sev == 2 ? "DANGER" : sev == 1 ? "WARN" : "info", f->text); }
    g_string_append(s, "\nNOTE: heuristic result, not a guarantee. 'Possible buffer overflow' means unsafe functions were found, not that the input is attacker-controlled.\n");
    return s;
}

static AvEntry mk_entry(const char *name, const void *data, gsize len) {
    AvEntry e; e.name = (char *)name; e.data = g_memdup2(data, len ? len : 1); e.len = len; return e;
}

void av_job_run(AvJob *j, const AvConfig *c) {
    GError *err = NULL;
    guint8 key[32];
    gboolean sealed_ok = FALSE;
    gchar *fdata = NULL; gsize flen = 0;
    char *vdir = NULL;
    Carve carves[3]; int ncarve = 0;
    char *ghidra_all_json = NULL;

    set_state(j, AV_S_SCANNING);
    av_job_logf(j, "=== %s  (from %s) ===", j->name, j->host);
    if (!j->staging || !g_file_test(j->staging, G_FILE_TEST_EXISTS)) { add_find(j, 1, "Download staging file is missing"); j->verdict = AV_V_ERROR; goto fail; }
    struct stat sb;
    if (stat(j->staging, &sb) == 0) { chmod(j->staging, 0600); if (sb.st_size > c->max_bytes) { add_find(j, 2, "File exceeds the size cap (%" G_GINT64_FORMAT " MB)", c->max_bytes >> 20); j->verdict = AV_V_ERROR; goto fail; } }

    /* 1. static scan on the staging copy */
    scan_core(j, j->staging, carves, &ncarve);
    if (g_atomic_int_get(&j->cancel)) goto cancelled;

    /* 2. seal into the vault (before anything else touches the data) */
    set_state(j, AV_S_SEALING);
    if (!g_file_get_contents(j->staging, &fdata, &flen, &err)) { add_find(j, 1, "Cannot read staging file: %s", err->message); g_clear_error(&err); j->verdict = AV_V_ERROR; goto fail; }
    if (!av_key_get(c, key)) { add_find(j, 1, "Could not obtain a vault key"); j->verdict = AV_V_ERROR; goto fail; }
    if (j->mode == AV_DL_RAM) { char *rt = av_runtime_dir(); vdir = rt ? g_build_filename(rt, "vault", NULL) : NULL; g_free(rt); }
    else vdir = g_strdup(c->vault_dir);
    if (!vdir) { add_find(j, 1, "No vault directory"); j->verdict = AV_V_ERROR; goto fail; }
    g_mkdir_with_parents(vdir, 0700);
    g_free(j->vault_path);
    j->vault_path = g_strdup_printf("%s/%s.avault", vdir, j->vault_id);
    char *meta = g_strdup_printf("{\"name\":\"%s\",\"host\":\"%s\",\"url\":\"%s\",\"sha256\":\"%s\",\"size\":%" G_GINT64_FORMAT ",\"mode\":%d,\"time\":%" G_GINT64_FORMAT "}\n",
                                 j->name, j->host, j->url, j->sha256, j->size, (int)j->mode, g_get_real_time() / G_USEC_PER_SEC);
    {
        AvEntry e[2] = { mk_entry("file", fdata, flen), mk_entry("meta.json", meta, strlen(meta)) };
        gboolean ok = av_vault_write(j->vault_path, key, e, 2, &err);
        g_free(e[0].data); g_free(e[1].data);
        if (!ok) { add_find(j, 1, "Could not create vault: %s", err->message); g_clear_error(&err); g_free(meta); j->verdict = AV_V_ERROR; goto fail; }
    }
    g_free(meta);
    sealed_ok = TRUE;
    av_job_logf(j, "vault sealed: %s (AES-256-GCM, %s)", j->vault_path, j->mode == AV_DL_RAM ? "RAM-only, wiped at exit" : "on disk");
    /* the plaintext copy on the host goes away now; analysis uses a private copy inside the sandbox */
    wipe_file(j->staging);
    if (g_atomic_int_get(&j->cancel)) goto cancelled;

    /* 3. Ghidra */
    {
        gboolean exec = j->detected && strstr(j->detected, "executable");
        char *gwhy = NULL;
        if (!av_ghidra_ok(c, &gwhy)) {
            if (exec || ncarve) add_find(j, 0, "Ghidra not available: %s", gwhy); else av_job_logf(j, "ghidra: not configured (%s); not needed for this file type", gwhy);
            g_free(gwhy);
        } else {
            set_state(j, AV_S_GHIDRA);
            j->ghidra_ran = TRUE;
            if (exec) {
                char *rj = NULL;
                if (run_ghidra_on(j, c, (const guint8 *)fdata, flen, "downloaded file", FALSE, &rj)) { j->ghidra_ok = TRUE; interpret_report(j, rj, "file"); j->ghidra_json = rj; }
            }
            for (int i = 0; i < ncarve && !g_atomic_int_get(&j->cancel); i++) {
                char *rj = NULL; char lab[64]; g_snprintf(lab, sizeof lab, "embedded @0x%zx", carves[i].off);
                if (run_ghidra_on(j, c, (const guint8 *)fdata + carves[i].off, carves[i].len, lab, FALSE, &rj)) { j->ghidra_ok = TRUE; interpret_report(j, rj, lab); if (!j->ghidra_json) j->ghidra_json = rj; else { g_free(rj); } }
            }
            if (!exec && !ncarve && c->ghidra_all && !g_atomic_int_get(&j->cancel) && flen > 16) {
                if (run_ghidra_on(j, c, (const guint8 *)fdata, flen, "raw bytes", TRUE, &ghidra_all_json)) {
                    j->ghidra_ok = TRUE; interpret_report(j, ghidra_all_json, "raw");
                    if (!j->ghidra_json) { j->ghidra_json = ghidra_all_json; ghidra_all_json = NULL; }
                }
            }
            if (!j->ghidra_ran || (!exec && !ncarve && !c->ghidra_all))
                av_job_logf(j, "ghidra: skipped - %s is not executable code (the static scanners above are the right tool for it; enable 'Ghidra on everything' to force a raw x86-64 pass)", j->detected ? j->detected : "file");
        }
    }
    if (g_atomic_int_get(&j->cancel)) goto cancelled;

    /* 4. verdict + re-seal with the outcome next to the file */
    set_state(j, AV_S_FINALIZING);
    if (!j->ghidra_ran) j->ghidra_ok = FALSE;
    finalize_verdict(j);
    av_job_logf(j, "=== VERDICT: %s - %s ===", av_verdict_name(j->verdict), j->summary);
    {
        GString *rt = report_text(j);
        char *tmeta = g_strdup_printf("{\"name\":\"%s\",\"host\":\"%s\",\"url\":\"%s\",\"sha256\":\"%s\",\"size\":%" G_GINT64_FORMAT ",\"mode\":%d,\"verdict\":\"%s\"}\n",
                                      j->name, j->host, j->url, j->sha256, j->size, (int)j->mode, av_verdict_name(j->verdict));
        AvEntry e[5]; int n = 0;
        e[n++] = mk_entry("file", fdata, flen);
        e[n++] = mk_entry("meta.json", tmeta, strlen(tmeta));
        e[n++] = mk_entry("report.txt", rt->str, rt->len);
        g_mutex_lock(&j->lock);
        e[n++] = mk_entry("analysis.log", j->log->str, j->log->len);
        g_mutex_unlock(&j->lock);
        if (j->ghidra_json) e[n++] = mk_entry("ghidra_report.json", j->ghidra_json, strlen(j->ghidra_json));
        gboolean ok = av_vault_write(j->vault_path, key, e, n, &err);
        for (int i = 0; i < n; i++) g_free(e[i].data);
        g_free(tmeta); g_string_free(rt, TRUE);
        if (!ok) { av_job_logf(j, "WARNING: could not store results in vault: %s", err->message); g_clear_error(&err); }
        else av_job_logf(j, "report, log and Ghidra output stored in the vault next to the file");
    }
    set_state(j, AV_S_DONE);
    goto cleanup;

cancelled:
    j->verdict = AV_V_ERROR;
    g_free(j->summary); j->summary = g_strdup("Cancelled before inspection finished: file is sealed and untrusted");
    av_job_logf(j, "=== cancelled ===");
    set_state(j, AV_S_CANCELLED);
    goto cleanup;
fail:
    if (j->verdict == AV_V_PENDING) j->verdict = AV_V_ERROR;
    g_free(j->summary);
    { const char *h = j->findings->len ? ((AvFinding *)j->findings->pdata[j->findings->len - 1])->text : "unknown error"; j->summary = g_strdup_printf("Could not be inspected: %s", h); }
    set_state(j, AV_S_FAILED);
cleanup:
    OPENSSL_cleanse(key, 32);
    if (fdata) { OPENSSL_cleanse(fdata, flen); g_free(fdata); }
    if (!sealed_ok && j->staging) wipe_file(j->staging);   /* never leave plaintext behind */
    g_free(vdir); g_free(ghidra_all_json);
}
