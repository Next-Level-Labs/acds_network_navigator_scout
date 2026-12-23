/* acds_voice.h - ACDS voice chat as an embeddable GTK widget (derived from acds_voice_chat_v4.c).
 *
 * The assistant may end a reply with action blocks:   <<ACTION {"tool":"open","url":"https://example.com"}>>
 * Those blocks are hidden from the transcript and never spoken; the host receives the raw reply through
 * hooks->on_reply and may continue the conversation with voice_inject_result(). */
#ifndef ACDS_VOICE_H
#define ACDS_VOICE_H
#include <gtk/gtk.h>

typedef struct { char accent[16], text_on_acc[16], view_bg[16], text_fg[16], border[16], text_sub[16], accent_hover[16]; } VoicePalette;

typedef struct {
    /* main thread; raw reply incl. <<ACTION ...>> blocks.  Return TRUE when an action is running: the turn then stays
     * "busy" until voice_inject_result() / voice_agent_done() is called with the same gen. */
    gboolean (*on_reply)(const char *raw_reply, guint gen, gpointer ud);
    const char *(*system_suffix)(gpointer ud);      /* appended to the system prompt on every turn; may be NULL */
    void (*on_stop)(gpointer ud);                   /* user pressed Stop / Clear */
    void (*on_user_turn)(gpointer ud);              /* a new message from the person (typed or spoken); NOT called for injected results */
    gboolean (*on_command)(const char *text, gpointer ud);  /* may be NULL; return TRUE when the host handled the message itself (no model turn) */
    gpointer ud;
} VoiceHooks;

GtkWidget *voice_embed_new(const VoiceHooks *hooks, const VoicePalette *pal);   /* call once; returns the panel */
void       voice_set_palette(const VoicePalette *pal);
void       voice_shutdown(void);

void       voice_submit(const char *text, gboolean from_voice);   /* start a turn as if the user typed/said it */
void       voice_inject_result(guint gen, const char *tool_text); /* feed a tool result back and continue */
void       voice_agent_done(guint gen);                           /* action finished, no further model turn */
void       voice_note(const char *text);                          /* small grey line in the transcript */
void       voice_say(const char *text);                           /* assistant bubble + speech */
void       voice_cancel(void);
void       voice_engine_preset(gboolean running);                 /* before voice_embed_new: start stopped (no models loaded) */
void       voice_engine_stop(void);                               /* cancel, mic off, unload models */
void       voice_engine_start(void);                              /* load models again */
gboolean   voice_engine_running(void);
gboolean   voice_busy(void);
void       voice_set_listening(gboolean on);                      /* hands-free microphone */
gboolean   voice_is_listening(void);
void       voice_ptt(gboolean down);                              /* push-to-talk from a shortcut */
const char*voice_backend_info(void);
void       voice_mic_level(float *db, float *thr_db);             /* live microphone level and the voice threshold, in dB */
void       voice_set_speak(gboolean on);                          /* read replies aloud */
gboolean   voice_get_speak(void);
void       voice_set_talk_type(gboolean on);                      /* ON = speech goes to the entry box instead of being sent */

/* shared parser: every <<ACTION {...}>> block in raw (quote-aware); returns newly allocated JSON strings in out */
void       voice_extract_actions(const char *raw, GPtrArray *out);
char      *voice_strip_actions(const char *raw);                  /* visible text, partial trailing block removed */
#endif
