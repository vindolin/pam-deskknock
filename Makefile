CC ?= cc
AR ?= ar
PKG_CONFIG ?= pkg-config
OPT ?= -O2 -g
CFLAGS ?= $(OPT)
WARNINGS := -Wall -Wextra -Wpedantic -Wshadow -Wformat=2 -Wstrict-prototypes \
            -Wmissing-prototypes -Wpointer-arith
HARDENING := -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2
LDFLAGS_HARDENING := -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack
CPPFLAGS += -Iinclude -D_GNU_SOURCE $(shell $(PKG_CONFIG) --cflags openssl 2>/dev/null)
CRYPTO_LIBS := $(shell $(PKG_CONFIG) --libs openssl 2>/dev/null || echo -lcrypto)
NCURSES_CFLAGS := $(shell $(PKG_CONFIG) --cflags ncursesw 2>/dev/null)
NCURSES_LIBS := $(shell $(PKG_CONFIG) --libs ncursesw 2>/dev/null || echo -lncursesw)

BUILD := build

LIB_SRCS := src/base64.c src/json.c src/log.c src/protocol.c src/config.c \
            src/crypto.c src/capture.c src/session.c
LIB_OBJS := $(LIB_SRCS:src/%.c=$(BUILD)/%.o)
PAM_OBJ := $(BUILD)/pam_desknock.o
TOOLS := $(BUILD)/desknock-keygen $(BUILD)/desknock-sim-phone $(BUILD)/desknock-auth $(BUILD)/desknock-setup
TEST_NAMES := test_json test_base64 test_protocol test_config test_crypto \
              test_capture test_session test_pam_load
TEST_BINS := $(addprefix $(BUILD)/,$(TEST_NAMES))

PAM_MODDIR ?= /usr/lib/security
BINDIR ?= /usr/bin
SYSCONFDIR ?= /etc
DESTDIR ?=

.PHONY: all test clean install uninstall

all: $(BUILD)/libdesknock.a $(BUILD)/pam_desknock.so $(TOOLS)

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/%.o: src/%.c | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) $(HARDENING) -fPIC -fvisibility=hidden -MMD -MP -c $< -o $@

$(PAM_OBJ): src/pam_desknock.c | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) $(HARDENING) -fPIC -fvisibility=hidden -MMD -MP -c $< -o $@

$(BUILD)/libdesknock.a: $(LIB_OBJS)
	$(AR) rcs $@ $^

$(BUILD)/pam_desknock.so: $(PAM_OBJ) $(BUILD)/libdesknock.a
	$(CC) -shared $(LDFLAGS_HARDENING) -o $@ $(PAM_OBJ) $(BUILD)/libdesknock.a $(CRYPTO_LIBS) -lpam

$(BUILD)/desknock-keygen: tools/desknock_keygen.c $(BUILD)/libdesknock.a | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) $(HARDENING) -fPIE -pie $(LDFLAGS_HARDENING) -o $@ $< $(BUILD)/libdesknock.a $(CRYPTO_LIBS)

$(BUILD)/desknock-sim-phone: tools/desknock_sim_phone.c $(BUILD)/libdesknock.a | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) $(HARDENING) -fPIE -pie $(LDFLAGS_HARDENING) -o $@ $< $(BUILD)/libdesknock.a $(CRYPTO_LIBS)

$(BUILD)/desknock-auth: tools/desknock_auth.c $(BUILD)/libdesknock.a | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) $(HARDENING) -fPIE -pie $(LDFLAGS_HARDENING) -o $@ $< $(BUILD)/libdesknock.a $(CRYPTO_LIBS)

$(BUILD)/desknock-setup: tools/desknock_setup.c $(BUILD)/libdesknock.a | $(BUILD)
	$(CC) $(CPPFLAGS) $(NCURSES_CFLAGS) $(CFLAGS) $(WARNINGS) $(HARDENING) -fPIE -pie $(LDFLAGS_HARDENING) -o $@ $< $(BUILD)/libdesknock.a $(CRYPTO_LIBS) $(NCURSES_LIBS) -lpthread

$(BUILD)/test_%: tests/test_%.c $(BUILD)/libdesknock.a tests/test_util.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) $(HARDENING) -fPIE -pie $(LDFLAGS_HARDENING) -o $@ $< $(BUILD)/libdesknock.a $(CRYPTO_LIBS) -lpthread -ldl

test: $(TEST_BINS) $(TOOLS)
	@set -e; for t in $(TEST_BINS); do echo "== $$t"; $$t; done
	@echo "== tests/test_setup.sh"; ./tests/test_setup.sh

install: all
	install -d $(DESTDIR)$(PAM_MODDIR) $(DESTDIR)$(BINDIR) $(DESTDIR)$(SYSCONFDIR)
	install -m 0755 $(BUILD)/pam_desknock.so $(DESTDIR)$(PAM_MODDIR)/pam_desknock.so
	install -m 0755 $(TOOLS) $(DESTDIR)$(BINDIR)/
	@if [ ! -e $(DESTDIR)$(SYSCONFDIR)/pam_desknock.conf ]; then \
		install -m 0640 etc/pam_desknock.conf.example $(DESTDIR)$(SYSCONFDIR)/pam_desknock.conf; \
		echo "Installed $(DESTDIR)$(SYSCONFDIR)/pam_desknock.conf (edit it!)"; \
	else \
		echo "Keeping existing $(DESTDIR)$(SYSCONFDIR)/pam_desknock.conf"; \
	fi

uninstall:
	rm -f $(DESTDIR)$(PAM_MODDIR)/pam_desknock.so
	rm -f $(DESTDIR)$(BINDIR)/desknock-keygen $(DESTDIR)$(BINDIR)/desknock-sim-phone $(DESTDIR)$(BINDIR)/desknock-auth $(DESTDIR)$(BINDIR)/desknock-setup

clean:
	rm -rf $(BUILD)

-include $(LIB_OBJS:.o=.d) $(PAM_OBJ:.o=.d)
