/* acds_vault_scan.inc - pure-C static scanner (included by acds_vault.c)
 * Runs on every download whatever its type: Ghidra only understands executables,
 * so this is what gives text/HTML/images/documents/archives an outcome. */

typedef enum { T_UNKNOWN, T_ELF, T_PE, T_MACHO, T_SCRIPT, T_JPEG, T_PNG, T_GIF, T_PDF, T_ZIP, T_GZIP,
               T_7Z, T_RAR, T_BZ2, T_XZ, T_OLE, T_HTML, T_SVG, T_TEXT, T_MEDIA, T_JAVACLASS, T_ISO } FType;

static const char *ftype_name(FType t) {
    switch (t) { case T_ELF: return "ELF executable"; case T_PE: return "Windows PE executable"; case T_MACHO: return "Mach-O executable";
        case T_SCRIPT: return "script (shebang)"; case T_JPEG: return "JPEG image"; case T_PNG: return "PNG image"; case T_GIF: return "GIF image";
        case T_PDF: return "PDF document"; case T_ZIP: return "ZIP-based archive/document"; case T_GZIP: return "gzip archive"; case T_7Z: return "7-Zip archive";
        case T_RAR: return "RAR archive"; case T_BZ2: return "bzip2 archive"; case T_XZ: return "xz archive"; case T_OLE: return "OLE2 (legacy Office)";
        case T_HTML: return "HTML"; case T_SVG: return "SVG"; case T_TEXT: return "plain text"; case T_MEDIA: return "audio/video";
        case T_JAVACLASS: return "Java class"; case T_ISO: return "disc image"; default: return "unknown binary data"; }
}
static gboolean ftype_is_exec(FType t) { return t == T_ELF || t == T_PE || t == T_MACHO || t == T_SCRIPT || t == T_JAVACLASS; }

static const guint8 *memfind(const guint8 *h, gsize hl, const char *n, gsize nl) {
    if (nl == 0 || hl < nl) return NULL;
    const guint8 *p = h, *end = h + hl - nl + 1;
    while (p < end) {
        p = memchr(p, n[0], end - p);
        if (!p) return NULL;
        if (!memcmp(p, n, nl)) return p;
        p++;
    }
    return NULL;
}
static const guint8 *memfind_ci(const guint8 *h, gsize hl, const char *n) {
    gsize nl = strlen(n);
    if (hl < nl) return NULL;
    char a = g_ascii_tolower(n[0]), b = g_ascii_toupper(n[0]);
    for (gsize i = 0; i + nl <= hl; i++) {
        if ((char)h[i] != a && (char)h[i] != b) continue;
        gsize k = 1;
        while (k < nl && g_ascii_tolower((char)h[i + k]) == g_ascii_tolower(n[k])) k++;
        if (k == nl) return h + i;
    }
    return NULL;
}
static guint32 rd32le(const guint8 *p) { return p[0] | (p[1] << 8) | (p[2] << 16) | ((guint32)p[3] << 24); }
static guint16 rd16le(const guint8 *p) { return p[0] | (p[1] << 8); }

static gboolean valid_pe_at(const guint8 *d, gsize n, gsize off) {
    if (off + 0x40 > n || d[off] != 'M' || d[off + 1] != 'Z') return FALSE;
    guint32 lf = rd32le(d + off + 0x3c);
    if (lf < 0x40 || lf > 0x1000 || off + lf + 6 > n) return FALSE;
    return !memcmp(d + off + lf, "PE\0\0", 4);
}
static gboolean valid_elf_at(const guint8 *d, gsize n, gsize off) {
    return off + 20 <= n && !memcmp(d + off, "\x7f" "ELF", 4) && (d[off + 4] == 1 || d[off + 4] == 2) &&
           (d[off + 5] == 1 || d[off + 5] == 2) && d[off + 6] == 1 && d[off + 16] >= 1 && d[off + 16] <= 4;
}
static gboolean valid_macho_at(const guint8 *d, gsize n, gsize off) {
    if (off + 8 > n) return FALSE;
    guint32 m = rd32le(d + off);
    return m == 0xfeedfacf || m == 0xfeedface || m == 0xcffaedfe || m == 0xcefaedfe;
}

static gboolean looks_text(const guint8 *d, gsize n) {
    gsize m = n < 65536 ? n : 65536, bad = 0;
    if (!m) return TRUE;
    for (gsize i = 0; i < m; i++) { guint8 c = d[i]; if (c == 0) return FALSE; if (c < 9 || (c > 13 && c < 32)) bad++; }
    return bad * 100 < m;
}

static FType detect_type(const guint8 *d, gsize n) {
    if (n >= 4 && valid_elf_at(d, n, 0)) return T_ELF;
    if (n >= 2 && d[0] == 'M' && d[1] == 'Z') return valid_pe_at(d, n, 0) ? T_PE : T_PE;
    if (n >= 4 && valid_macho_at(d, n, 0)) return T_MACHO;
    if (n >= 4 && !memcmp(d, "\xca\xfe\xba\xbe", 4)) return (n > 8 && d[7] < 40 && d[7] > 0 && d[6] == 0 && d[4] == 0 && d[5] == 0 && rd32le(d + 4) != 0) ? T_MACHO : T_JAVACLASS;
    if (n >= 2 && d[0] == '#' && d[1] == '!') return T_SCRIPT;
    if (n >= 3 && d[0] == 0xff && d[1] == 0xd8 && d[2] == 0xff) return T_JPEG;
    if (n >= 8 && !memcmp(d, "\x89PNG\r\n\x1a\n", 8)) return T_PNG;
    if (n >= 6 && (!memcmp(d, "GIF87a", 6) || !memcmp(d, "GIF89a", 6))) return T_GIF;
    if (n >= 5 && !memcmp(d, "%PDF-", 5)) return T_PDF;
    if (n >= 4 && !memcmp(d, "PK\3\4", 4)) return T_ZIP;
    if (n >= 4 && !memcmp(d, "PK\5\6", 4)) return T_ZIP;
    if (n >= 2 && d[0] == 0x1f && d[1] == 0x8b) return T_GZIP;
    if (n >= 6 && !memcmp(d, "7z\xbc\xaf\x27\x1c", 6)) return T_7Z;
    if (n >= 6 && !memcmp(d, "Rar!\x1a\x07", 6)) return T_RAR;
    if (n >= 3 && !memcmp(d, "BZh", 3)) return T_BZ2;
    if (n >= 6 && !memcmp(d, "\xfd" "7zXZ\0", 6)) return T_XZ;
    if (n >= 8 && !memcmp(d, "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 8)) return T_OLE;
    if (n >= 12 && (!memcmp(d + 4, "ftyp", 4) || !memcmp(d, "RIFF", 4) || !memcmp(d, "OggS", 4) || !memcmp(d, "ID3", 3) || !memcmp(d, "fLaC", 4) || (d[0] == 0x1a && d[1] == 0x45 && d[2] == 0xdf && d[3] == 0xa3))) return T_MEDIA;
    if (n > 0x8006 && !memcmp(d + 0x8001, "CD001", 5)) return T_ISO;
    if (looks_text(d, n)) {
        gsize m = n < 8192 ? n : 8192;
        if (memfind_ci(d, m, "<svg")) return T_SVG;
        if (memfind_ci(d, m, "<html") || memfind_ci(d, m, "<!doctype html") || memfind_ci(d, m, "<script") || memfind_ci(d, m, "<body")) return T_HTML;
        return T_TEXT;
    }
    return T_UNKNOWN;
}

/* family the file NAME promises */
static FType claimed_type(const char *name, gboolean *known) {
    *known = TRUE;
    const char *dot = strrchr(name, '.');
    if (!dot || !dot[1]) { *known = FALSE; return T_UNKNOWN; }
    char *e = g_ascii_strdown(dot + 1, -1);
    FType t = T_UNKNOWN; *known = TRUE;
#define IS(s) (!strcmp(e, s))
    if (IS("jpg") || IS("jpeg") || IS("jpe")) t = T_JPEG;
    else if (IS("png")) t = T_PNG; else if (IS("gif")) t = T_GIF;
    else if (IS("pdf")) t = T_PDF;
    else if (IS("zip") || IS("docx") || IS("xlsx") || IS("pptx") || IS("odt") || IS("ods") || IS("jar") || IS("apk") || IS("epub") || IS("xpi") || IS("whl")) t = T_ZIP;
    else if (IS("gz") || IS("tgz")) t = T_GZIP; else if (IS("7z")) t = T_7Z; else if (IS("rar")) t = T_RAR;
    else if (IS("bz2")) t = T_BZ2; else if (IS("xz")) t = T_XZ;
    else if (IS("doc") || IS("xls") || IS("ppt") || IS("msi")) t = T_OLE;
    else if (IS("html") || IS("htm") || IS("xhtml")) t = T_HTML; else if (IS("svg")) t = T_SVG;
    else if (IS("txt") || IS("csv") || IS("log") || IS("md") || IS("json") || IS("xml") || IS("ini") || IS("conf") || IS("rtf") || IS("css") || IS("yaml") || IS("yml")) t = T_TEXT;
    else if (IS("mp3") || IS("mp4") || IS("mkv") || IS("avi") || IS("wav") || IS("flac") || IS("ogg") || IS("webm") || IS("mov") || IS("m4a")) t = T_MEDIA;
    else if (IS("exe") || IS("dll") || IS("scr") || IS("sys") || IS("com") || IS("cpl")) t = T_PE;
    else if (IS("elf") || IS("so") || IS("out") || IS("ko")) t = T_ELF;
    else if (IS("sh") || IS("py") || IS("pl") || IS("rb") || IS("bat") || IS("cmd") || IS("ps1") || IS("vbs") || IS("js") || IS("php")) t = T_SCRIPT;
    else if (IS("iso") || IS("img")) t = T_ISO;
    else *known = FALSE;
#undef IS
    g_free(e);
    return t;
}

static double entropy(const guint8 *d, gsize n) {
    if (!n) return 0;
    guint64 c[256] = { 0 };
    for (gsize i = 0; i < n; i++) c[d[i]]++;
    double e = 0;
    for (int i = 0; i < 256; i++) if (c[i]) { double q = (double)c[i] / n; e -= q * log2(q); }
    return e;
}

/* bytes after the logical end of an image */
static gsize image_trailer(FType t, const guint8 *d, gsize n) {
    if (t == T_JPEG) {                       /* walk the segments to the real EOI (not a lazy memrchr: thumbnails contain FFD9) */
        gsize p = 2;
        while (p + 4 <= n) {
            if (d[p] != 0xff) { p++; continue; }
            guint8 m = d[p + 1];
            if (m == 0xff) { p++; continue; }
            if (m == 0xd9) return n - (p + 2);
            if (m == 0x00 || (m >= 0xd0 && m <= 0xd7) || m == 0x01) { p += 2; continue; }
            if (m == 0xda) {                  /* scan data: find next marker that is not stuffing/restart */
                gsize q = p + 2 + ((d[p + 2] << 8) | d[p + 3]);
                while (q + 1 < n) {
                    if (d[q] == 0xff && d[q + 1] != 0x00 && !(d[q + 1] >= 0xd0 && d[q + 1] <= 0xd7) && d[q + 1] != 0xff) break;
                    q++;
                }
                p = q; continue;
            }
            p += 2 + ((d[p + 2] << 8) | d[p + 3]);
        }
        return 0;
    }
    if (t == T_PNG) {
        gsize p = 8;
        while (p + 12 <= n) {
            guint32 len = (d[p] << 24) | (d[p + 1] << 16) | (d[p + 2] << 8) | d[p + 3];
            if (!memcmp(d + p + 4, "IEND", 4)) return (p + 12 <= n) ? n - (p + 12) : 0;
            if ((gsize)len + 12 > n - p) return 0;
            p += 12 + len;
        }
    }
    return 0;
}

static void scan_embedded(AvJob *j, const guint8 *d, gsize n, FType t, const char *path, int *carved_n, gsize *carved_off, gsize *carved_len) {
    /* executables hiding inside something that is not an executable */
    gsize limit = n;
    for (gsize i = 1; i + 64 < limit && *carved_n < 3; ) {
        const guint8 *e = memchr(d + i, '\x7f', limit - i);
        const guint8 *m = memchr(d + i, 'M', limit - i);
        const guint8 *c = memchr(d + i, 0xcf, limit - i);
        const guint8 *best = e;
        if (m && (!best || m < best)) best = m;
        if (c && (!best || c < best)) best = c;
        if (!best) break;
        gsize off = best - d; i = off + 1;
        const char *kind = NULL;
        if (*best == 0x7f && valid_elf_at(d, n, off)) kind = "ELF";
        else if (*best == 'M' && valid_pe_at(d, n, off)) kind = "Windows PE";
        else if (*best == 0xcf && valid_macho_at(d, n, off)) kind = "Mach-O";
        if (!kind) continue;
        add_find(j, 2, "Embedded %s executable at offset 0x%zx inside a %s", kind, off, ftype_name(t));
        carved_off[*carved_n] = off; carved_len[*carved_n] = n - off; (*carved_n)++;
        i = off + 64;
    }
    (void)path;
}

static void scan_text_like(AvJob *j, const guint8 *d, gsize n, FType t) {
    static const struct { const char *pat; int sev; const char *msg; } T[] = {
        { "<script", 0, "contains <script> (normal for web pages)" },
        { "eval(", 1, "uses eval()" }, { "unescape(", 1, "uses unescape() (common obfuscation)" },
        { "fromCharCode", 1, "builds code with fromCharCode (common obfuscation)" },
        { "atob(", 1, "decodes base64 in script (atob)" },
        { "document.write(", 0, "uses document.write" },
        { "<iframe", 1, "contains an <iframe>" },
        { "http-equiv=\"refresh\"", 1, "meta-refresh redirect" },
        { "javascript:", 1, "javascript: URL" },
        { "onerror=", 1, "inline onerror handler" },
        { "ActiveXObject", 2, "uses ActiveXObject (Windows script host)" },
        { "WScript.Shell", 2, "uses WScript.Shell (runs commands)" },
        { "powershell -", 2, "invokes PowerShell with arguments" },
        { "-EncodedCommand", 2, "PowerShell encoded command" },
        { "cmd.exe /c", 2, "runs cmd.exe /c" },
        { "/dev/tcp/", 2, "bash /dev/tcp reverse-shell pattern" },
        { "| sh", 1, "pipes into a shell" }, { "| bash", 1, "pipes into a shell" },
        { "rm -rf /", 2, "rm -rf / pattern" },
        { "chmod +x", 1, "marks something executable" },
        { "base64 -d", 1, "decodes base64 then (probably) runs it" },
        { "<?php", 2, "contains PHP code" },
        { "<%@", 1, "contains server-page code" },
        { "Auto_Open", 2, "auto-run macro" }, { "AutoOpen", 2, "auto-run macro" },
        { "xmlhttprequest", 0, "makes network requests from script" },
        { ".onion", 1, "mentions a .onion address" },
        { "-----BEGIN PRIVATE KEY", 2, "contains a private key" }, { "-----BEGIN RSA PRIVATE KEY", 2, "contains a private key" },
    };
    for (guint i = 0; i < G_N_ELEMENTS(T); i++) {
        if (t == T_HTML && (!strcmp(T[i].pat, "<script") )) { if (memfind_ci(d, n, T[i].pat)) add_find(j, 0, "HTML %s", T[i].msg); continue; }
        if (memfind_ci(d, n, T[i].pat)) add_find(j, T[i].sev, "%s %s", t == T_HTML ? "HTML" : t == T_SVG ? "SVG" : "text", T[i].msg);
    }
    /* a long base64 blob is a classic payload carrier */
    gsize run = 0, best = 0;
    for (gsize i = 0; i < n; i++) {
        guint8 c = d[i];
        if (g_ascii_isalnum(c) || c == '+' || c == '/' || c == '=') { if (++run > best) best = run; } else run = 0;
    }
    if (best > 4000) add_find(j, 1, "Contains a %zu-byte base64-looking blob", best);
}

static void scan_pdf(AvJob *j, const guint8 *d, gsize n) {
    static const struct { const char *k; int sev; const char *m; } K[] = {
        { "/JavaScript", 1, "PDF contains JavaScript" }, { "/JS", 1, "PDF contains JavaScript (/JS)" },
        { "/OpenAction", 1, "PDF runs an action when opened (/OpenAction)" },
        { "/AA", 0, "PDF has additional-actions (/AA)" },
        { "/Launch", 2, "PDF can launch an external program (/Launch)" },
        { "/EmbeddedFile", 1, "PDF carries an embedded file" },
        { "/SubmitForm", 1, "PDF can submit form data to a server" },
        { "/URI", 0, "PDF contains links" },
        { "/RichMedia", 1, "PDF contains Flash/rich media" },
        { "/XFA", 1, "PDF uses XFA forms (large attack surface)" },
    };
    for (guint i = 0; i < G_N_ELEMENTS(K); i++) if (memfind(d, n, K[i].k, strlen(K[i].k))) add_find(j, K[i].sev, "%s", K[i].m);
    if (memfind(d, n, "/Encrypt", 8)) add_find(j, 0, "PDF is encrypted/password protected: contents could not be inspected");
}

static gboolean bad_ext(const char *n) {
    static const char *E[] = { ".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".lnk", ".msi",
        ".jar", ".com", ".pif", ".cpl", ".sh", ".elf", ".so", ".apk", ".reg", ".iso", NULL };
    char *l = g_ascii_strdown(n, -1); gboolean r = FALSE;
    for (int i = 0; E[i]; i++) if (g_str_has_suffix(l, E[i])) { r = TRUE; break; }
    g_free(l); return r;
}
static gboolean double_ext(const char *n) {
    char *l = g_ascii_strdown(n, -1); gboolean r = FALSE;
    static const char *D[] = { ".pdf.", ".doc.", ".docx.", ".jpg.", ".jpeg.", ".png.", ".txt.", ".xls.", ".xlsx.", ".mp3.", ".mp4.", NULL };
    if (bad_ext(l)) for (int i = 0; D[i]; i++) if (strstr(l, D[i])) { r = TRUE; break; }
    g_free(l); return r;
}

static void scan_zip(AvJob *j, const guint8 *d, gsize n) {
    gsize eocd = 0; gboolean fnd = FALSE;
    for (gsize i = n >= 22 ? n - 22 : 0; ; i--) {
        if (i + 22 <= n && !memcmp(d + i, "PK\5\6", 4)) { eocd = i; fnd = TRUE; break; }
        if (i == 0 || n - i > 65557) break;
    }
    if (!fnd) { add_find(j, 1, "ZIP central directory missing or damaged (could be truncated or deliberately malformed)"); return; }
    guint cnt = rd16le(d + eocd + 10); guint32 cdo = rd32le(d + eocd + 16);
    if (cdo >= n) { add_find(j, 1, "ZIP central directory offset is outside the file"); return; }
    gsize p = cdo; guint seen = 0, exec_n = 0; gboolean macro = FALSE, encrypted = FALSE; guint64 total_unc = 0;
    GString *first = g_string_new(NULL);
    while (p + 46 <= n && !memcmp(d + p, "PK\1\2", 4) && seen < 20000) {
        guint16 flags = rd16le(d + p + 8); guint32 unc = rd32le(d + p + 24);
        guint16 nl = rd16le(d + p + 28), xl = rd16le(d + p + 30), cl = rd16le(d + p + 32);
        if (p + 46 + nl > n) break;
        char *nm = g_strndup((char *)d + p + 46, nl);
        for (char *q = nm; *q; q++) if ((guchar)*q < 0x20) *q = '?';
        total_unc += unc;
        if (flags & 1) encrypted = TRUE;
        if (strstr(nm, "../") || strstr(nm, "..\\") || nm[0] == '/') add_find(j, 2, "Archive entry '%s' tries to escape its folder (zip-slip)", nm);
        if (double_ext(nm)) add_find(j, 2, "Archive entry '%s' has a double extension disguising an executable", nm);
        else if (bad_ext(nm)) { exec_n++; if (exec_n <= 5) add_find(j, 1, "Archive contains executable-type file '%s'", nm); }
        if (strstr(nm, "vbaProject.bin")) macro = TRUE;
        if (seen < 12) g_string_append_printf(first, "%s%s", seen ? ", " : "", nm);
        g_free(nm);
        p += 46 + nl + xl + cl; seen++;
    }
    add_find(j, 0, "Archive lists %u entries%s%s", seen, seen ? ": " : "", first->str);
    if (seen != cnt) add_find(j, 1, "ZIP entry count (%u) does not match its directory (%u)", cnt, seen);
    if (macro) add_find(j, 1, "Office document contains VBA macros (vbaProject.bin)");
    if (encrypted) add_find(j, 0, "Archive has encrypted entries: contents not inspectable");
    if (n && total_unc / (n ? n : 1) > 1000 && total_unc > 500 * 1024 * 1024) add_find(j, 1, "Archive expands %.0fx (possible decompression bomb)", (double)total_unc / n);
    g_string_free(first, TRUE);
}

static void scan_ole(AvJob *j, const guint8 *d, gsize n) {
    if (memfind(d, n, "_VBA_PROJECT", 12) || memfind(d, n, "VBA", 3) ) add_find(j, 1, "Legacy Office document contains VBA macros");
    if (memfind_ci(d, n, "AutoOpen") || memfind_ci(d, n, "Auto_Open") || memfind_ci(d, n, "Document_Open")) add_find(j, 2, "Macro runs automatically when the document opens");
    if (memfind_ci(d, n, "Shell(") || memfind_ci(d, n, "WScript.Shell") || memfind_ci(d, n, "powershell")) add_find(j, 2, "Macro can run programs (Shell/WScript/powershell)");
}

static gboolean is_media_or_packed(FType t) {
    return t == T_JPEG || t == T_PNG || t == T_GIF || t == T_ZIP || t == T_GZIP || t == T_7Z || t == T_RAR || t == T_BZ2 || t == T_XZ || t == T_MEDIA || t == T_ISO;
}

/* carved regions to hand to Ghidra: stored on the job via the ghidra pipeline */
typedef struct { gsize off, len; } Carve;
static void scan_core(AvJob *j, const char *path, Carve *carves, int *ncarve) {
    GMappedFile *mf = g_mapped_file_new(path, FALSE, NULL);
    if (!mf) { add_find(j, 1, "Could not read the downloaded file for scanning"); return; }
    const guint8 *d = (const guint8 *)g_mapped_file_get_contents(mf);
    gsize n = g_mapped_file_get_length(mf);
    j->size = n;
    char *hx = NULL;
    { guint8 h[32]; SHA256(d, n, h); (void)hx; for (int i = 0; i < 32; i++) sprintf(j->sha256 + 2 * i, "%02x", h[i]); }
    if (n == 0) { add_find(j, 1, "File is empty (0 bytes)"); g_free(j->detected); j->detected = g_strdup("empty"); g_mapped_file_unref(mf); return; }
    FType t = detect_type(d, n);
    gboolean known; FType c = claimed_type(j->name, &known);
    g_free(j->detected); j->detected = g_strdup(ftype_name(t));
    g_free(j->claimed); j->claimed = g_strdup(known ? ftype_name(c) : "(no recognised extension)");
    av_job_logf(j, "type by content : %s", j->detected);
    av_job_logf(j, "type by name    : %s", j->claimed);
    av_job_logf(j, "sha256          : %s", j->sha256);
    av_job_logf(j, "size            : %" G_GINT64_FORMAT " bytes", (gint64)n);

    /* 1. the lie detector: name vs content */
    if (known && c != t) {
        gboolean ok_pair = (c == T_TEXT && (t == T_HTML || t == T_SVG || t == T_SCRIPT)) || (c == T_HTML && t == T_TEXT) || (c == T_SVG && t == T_HTML) ||
                           (c == T_SCRIPT && t == T_TEXT) || (c == T_ELF && t == T_UNKNOWN) || (c == T_MEDIA && t == T_UNKNOWN) || (c == T_ISO && t == T_UNKNOWN) ||
                           (c == T_OLE && t == T_ZIP) || (c == T_ZIP && t == T_UNKNOWN && FALSE) || (c == T_TEXT && t == T_UNKNOWN && FALSE) ||
                           (c == T_PE && t == T_PE);
        if (ftype_is_exec(t) && !ftype_is_exec(c))
            add_find(j, 2, "File is named as %s but its content is %s", ftype_name(c), ftype_name(t));
        else if (!ok_pair)
            add_find(j, 1, "File is named as %s but its content looks like %s", ftype_name(c), ftype_name(t));
    }
    if (double_ext(j->name)) add_find(j, 2, "File name '%s' uses a double extension to hide an executable type", j->name);
    if (strstr(j->name, "\xe2\x80\xae")) add_find(j, 2, "File name contains a right-to-left override character (spoofed extension)");

    /* 2. type specific */
    switch (t) {
    case T_ELF: case T_PE: case T_MACHO: case T_JAVACLASS:
        add_find(j, 0, "Executable code (%s): it is never auto-trusted, it is only inspected", ftype_name(t));
        break;
    case T_SCRIPT: add_find(j, 0, "Script with shebang: it is never auto-trusted"); scan_text_like(j, d, n, T_TEXT); break;
    case T_HTML: case T_SVG: case T_TEXT:
        scan_text_like(j, d, n, t);
        if (t == T_TEXT && c == T_SCRIPT) add_find(j, 0, "Script source file");
        if (t == T_SVG && memfind_ci(d, n, "<script")) add_find(j, 2, "SVG image contains executable <script> (an 'image' that runs code)");
        break;
    case T_PDF: scan_pdf(j, d, n); break;
    case T_ZIP: scan_zip(j, d, n); break;
    case T_OLE: scan_ole(j, d, n); break;
    case T_JPEG: case T_PNG: {
        gsize tr = image_trailer(t, d, n);
        if (tr > 0) add_find(j, tr > 64 ? 2 : 1, "%zu bytes of extra data follow the end of the image (appended payload?)", tr);
        break; }
    default: break;
    }

    /* 3. anything that should be inert but carries code */
    if (!ftype_is_exec(t) && t != T_HTML && t != T_SVG && t != T_TEXT) {
        int ec = 0; gsize eo[3], el[3];
        scan_embedded(j, d, n, t, path, &ec, eo, el);
        for (int k = 0; k < ec && *ncarve < 3; k++) { carves[*ncarve].off = eo[k]; carves[*ncarve].len = el[k]; (*ncarve)++; }
        if (t == T_JPEG || t == T_PNG || t == T_GIF || t == T_MEDIA) {
            if (memfind_ci(d, n, "<script") || memfind_ci(d, n, "<?php") || memfind_ci(d, n, "powershell") || memfind_ci(d, n, "/bin/sh") || memfind_ci(d, n, "cmd.exe"))
                add_find(j, 2, "Code-like text found inside a %s (script/shell markers in an image/media file)", ftype_name(t));
            if (n > 512 && memfind(d + 512, n - 512, "PK\3\4", 4)) add_find(j, 2, "A ZIP archive is hidden inside this %s", ftype_name(t));
        }
        if (t == T_PDF && memfind(d, n, "MZ", 2) && *ncarve) add_find(j, 2, "Executable inside a PDF");
    }

    /* 4. entropy */
    double e = entropy(d, n < (16u << 20) ? n : (16u << 20));
    av_job_logf(j, "entropy         : %.2f bits/byte", e);
    if (e > 7.5 && !is_media_or_packed(t) && n > 4096) add_find(j, 1, "Very high entropy (%.2f): encrypted or packed content", e);
    g_mapped_file_unref(mf);
}

void av_static_scan(AvJob *j, const char *path) {
    Carve carves[3]; int nc = 0;
    scan_core(j, path, carves, &nc);
}
