# ACDS Tor browser (Network Navigator): AI-driven browser, login vault, voice assistant,
# download vault + Ghidra inspection, and Comms (onion-to-onion encrypted chat).
# deps (Debian/Ubuntu): libgtk-3-dev libwebkit2gtk-4.1-dev libjson-glib-dev libssl-dev zlib1g-dev libpulse-dev
#   runtime: bubblewrap, a JDK 17+ and Ghidra for the Ghidra part; espeak-ng for speech output (any TTS command works)
# Real speech/AI engines are optional. Build them in and point the variables at your installs, e.g.:
#   make WHISPER_CFLAGS="-I$HOME/whisper.cpp/include -I$HOME/whisper.cpp/ggml/include" WHISPER_LIBS="-L$HOME/whisper.cpp/build/src -lwhisper" \
#        LLAMA_CFLAGS="-I$HOME/llama.cpp/include -I$HOME/llama.cpp/ggml/include" LLAMA_LIBS="-L$HOME/llama.cpp/build/bin -lllama -lggml"
# (without them the voice panel still works with an "External AI command" and the stub speech engine)
CC      ?= gcc
CFLAGS  ?= -O2 -g -Wall -Wextra -Wno-unused-parameter -Wno-deprecated-declarations
GTKW    := $(shell pkg-config --cflags gtk+-3.0 webkit2gtk-4.1)
GTKL    := $(shell pkg-config --libs gtk+-3.0 webkit2gtk-4.1)
ENG     := $(shell pkg-config --cflags glib-2.0 gio-2.0 json-glib-1.0 openssl zlib)
ENGL    := $(shell pkg-config --libs glib-2.0 gio-2.0 json-glib-1.0 openssl zlib) -lm
PA      := $(shell pkg-config --cflags libpulse-simple)
PAL     := $(shell pkg-config --libs libpulse-simple)
SRC_INC := acds_vault_scan.inc acds_vault_run.inc
UI_INC  := acds_vault_ui.inc acds_login_ui.inc acds_ai.inc acds_ua_ui.inc acds_cookies_ui.inc acds_security.inc acds_header.inc acds_hud.inc acds_about.inc acds_logo.h acds_flags.inc acds_panels.inc acds_options.inc acds_comms.h acds_comms.inc acds_comms_ui.inc
# ---- speech / AI engines: found automatically, nothing to edit ----------------------------------------------
# Looks for llama.h / whisper.h in /usr/local, /usr, ~/llama.cpp, ~/whisper.cpp (or pkg-config). Override with
# WHISPER_CFLAGS/WHISPER_LIBS/LLAMA_CFLAGS/LLAMA_LIBS, or switch one off with NO_WHISPER=1 / NO_LLAMA=1.
find_hdr = $(firstword $(wildcard $(1:%=/usr/local/include/%) $(1:%=/usr/include/%) $(1:%=$(HOME)/llama.cpp/include/%) $(1:%=$(HOME)/whisper.cpp/include/%)))
ifeq ($(NO_LLAMA)$(LLAMA_LIBS),)
  LLAMA_H := $(call find_hdr,llama.h)
  ifneq ($(LLAMA_H),)
    LLAMA_ROOT := $(patsubst %/include/llama.h,%,$(LLAMA_H))
    LLAMA_CFLAGS := -I$(dir $(LLAMA_H)) $(if $(wildcard $(LLAMA_ROOT)/ggml/include),-I$(LLAMA_ROOT)/ggml/include)
    LLAMA_LIBS := -L$(LLAMA_ROOT)/lib -L$(LLAMA_ROOT)/build/bin -L/usr/local/lib -Wl,-rpath,$(LLAMA_ROOT)/lib -Wl,-rpath,/usr/local/lib -lllama -lggml
  endif
endif
ifeq ($(NO_WHISPER)$(WHISPER_LIBS),)
  WHISPER_H := $(call find_hdr,whisper.h)
  ifneq ($(WHISPER_H),)
    WHISPER_ROOT := $(patsubst %/include/whisper.h,%,$(WHISPER_H))
    WHISPER_CFLAGS := -I$(dir $(WHISPER_H))
    WHISPER_LIBS := -L$(WHISPER_ROOT)/lib -L$(WHISPER_ROOT)/build/src -L/usr/local/lib -Wl,-rpath,$(WHISPER_ROOT)/lib -Wl,-rpath,/usr/local/lib -lwhisper
  endif
endif
VOICE_DEFS := $(if $(WHISPER_LIBS),-DUSE_WHISPER $(WHISPER_CFLAGS),) $(if $(LLAMA_LIBS),-DUSE_LLAMA $(LLAMA_CFLAGS),)
VOICE_LIBS := $(WHISPER_LIBS) $(LLAMA_LIBS) -lpthread
$(info voice engines: whisper=$(if $(WHISPER_LIBS),yes,no (stub))  llama=$(if $(LLAMA_LIBS),yes,no (stub or external command)))

all:   acds_navigator_scout

# NOTE: this tree ships av_script.h and js_ai.h already generated (no scripts/
# or js/ dirs here to regenerate them from - that's fine, they don't need to
# change unless you're editing the embedded Ghidra/JS source, in which case
# copy scripts/AcdsReport.java and js/*.js over from the other Navigator tree
# plus tools_gen_script.py / tools_gen_js.py, then `make` will pick them up.
acds_browser_v16: acds_ab_new_browser_v16.c acds_ab_mossy_green.c acds_vault.c acds_vault.h acds_cred.c acds_cred.h acds_voice.c acds_voice.h av_script.h js_ai.h $(UI_INC) $(SRC_INC)
	$(CC) $(CFLAGS) $(GTKW) $(ENG) $(PA) -c acds_voice.c -o acds_voice.o $(VOICE_DEFS)
	$(CC) $(CFLAGS) $(GTKW) $(ENG) acds_ab_new_browser_v16.c acds_vault.c acds_cred.c acds_voice.o -o $@ $(GTKL) $(ENGL) $(PAL) $(VOICE_LIBS)

acds_navigator_scout: acds_navigator_scout.c acds_ab_mossy_green.c acds_vault.c acds_vault.h acds_cred.c acds_cred.h acds_voice.c acds_voice.h av_script.h js_ai.h $(UI_INC) $(SRC_INC)
	$(CC) $(CFLAGS) $(GTKW) $(ENG) $(PA) -c acds_voice.c -o acds_voice.o $(VOICE_DEFS)
	$(CC) $(CFLAGS) $(GTKW) $(ENG) acds_navigator_scout.c acds_vault.c acds_cred.c acds_voice.o -o $@ $(GTKL) $(ENGL) $(PAL) $(VOICE_LIBS)


clean:
	rm -f acds_browser_v16 acds_navigator_scout acds_voice.o
.PHONY: all clean
