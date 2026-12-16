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
QR_CFLAGS := $(shell $(PKG_CONFIG) --cflags libqrencode 2>/dev/null)
QR_LIBS := $(shell $(PKG_CONFIG) --libs libqrencode 2>/dev/null)
ifneq ($(strip $(QR_LIBS)),)
CPPFLAGS += -DHAVE_QRENCODE
endif

BUILD := build

LIB_SRCS := src/base64.c src/json.c src/log.c src/protocol.c src/config.c \
            src/crypto.c src/capture.c src/session.c src/pair.c
LIB_OBJS := $(LIB_SRCS:src/%.c=$(BUILD)/%.o)
PAM_OBJ := $(BUILD)/pam_deskknock.o
TOOLS := $(BUILD)/deskknock-keygen $(BUILD)/deskknock-sim-phone $(BUILD)/deskknock-auth $(BUILD)/deskknock-setup
TEST_NAMES := test_json test_base64 test_protocol test_config test_crypto \
              test_capture test_session test_pam_load test_pair
TEST_BINS := $(addprefix $(BUILD)/,$(TEST_NAMES))

PAM_MODDIR ?= /usr/lib/security
BINDIR ?= /usr/bin
SYSCONFDIR ?= /etc
DESTDIR ?=

.PHONY: all test clean install uninstall

all: $(BUILD)/libdeskknock.a $(BUILD)/pam_deskknock.so $(TOOLS)

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/%.o: src/%.c | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) $(HARDENING) -fPIC -fvisibility=hidden -MMD -MP -c $< -o $@

$(PAM_OBJ): src/pam_deskknock.c | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) $(HARDENING) -fPIC -fvisibility=hidden -MMD -MP -c $< -o $@

$(BUILD)/libdeskknock.a: $(LIB_OBJS)
	$(AR) rcs $@ $^

$(BUILD)/pam_deskknock.so: $(PAM_OBJ) $(BUILD)/libdeskknock.a
	$(CC) -shared $(LDFLAGS_HARDENING) -o $@ $(PAM_OBJ) $(BUILD)/libdeskknock.a $(CRYPTO_LIBS) -lpam

$(BUILD)/deskknock-keygen: tools/deskknock_keygen.c $(BUILD)/libdeskknock.a | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) $(HARDENING) -fPIE -pie $(LDFLAGS_HARDENING) -o $@ $< $(BUILD)/libdeskknock.a $(CRYPTO_LIBS)

$(BUILD)/deskknock-sim-phone: tools/deskknock_sim_phone.c $(BUILD)/libdeskknock.a | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) $(HARDENING) -fPIE -pie $(LDFLAGS_HARDENING) -o $@ $< $(BUILD)/libdeskknock.a $(CRYPTO_LIBS)

$(BUILD)/deskknock-auth: tools/deskknock_auth.c $(BUILD)/libdeskknock.a | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) $(HARDENING) -fPIE -pie $(LDFLAGS_HARDENING) -o $@ $< $(BUILD)/libdeskknock.a $(CRYPTO_LIBS)

$(BUILD)/deskknock-setup: tools/deskknock_setup.c $(BUILD)/libdeskknock.a | $(BUILD)
	$(CC) $(CPPFLAGS) $(NCURSES_CFLAGS) $(QR_CFLAGS) $(CFLAGS) $(WARNINGS) $(HARDENING) -fPIE -pie $(LDFLAGS_HARDENING) -o $@ $< $(BUILD)/libdeskknock.a $(CRYPTO_LIBS) $(NCURSES_LIBS) $(QR_LIBS) -lpthread

$(BUILD)/test_%: tests/test_%.c $(BUILD)/libdeskknock.a tests/test_util.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) $(HARDENING) -fPIE -pie $(LDFLAGS_HARDENING) -o $@ $< $(BUILD)/libdeskknock.a $(CRYPTO_LIBS) -lpthread -ldl

test: $(TEST_BINS) $(TOOLS) $(BUILD)/pam_deskknock.so
	@set -e; for t in $(TEST_BINS); do echo "== $$t"; $$t; done
	@echo "== tests/test_setup.sh"; ./tests/test_setup.sh

install: all
	install -d $(DESTDIR)$(PAM_MODDIR) $(DESTDIR)$(BINDIR) $(DESTDIR)$(SYSCONFDIR)
	install -m 0755 $(BUILD)/pam_deskknock.so $(DESTDIR)$(PAM_MODDIR)/pam_deskknock.so
	install -m 0755 $(TOOLS) $(DESTDIR)$(BINDIR)/
	@if [ ! -e $(DESTDIR)$(SYSCONFDIR)/pam_deskknock.conf ]; then \
		install -m 0640 etc/pam_deskknock.conf.example $(DESTDIR)$(SYSCONFDIR)/pam_deskknock.conf; \
		echo "Installed $(DESTDIR)$(SYSCONFDIR)/pam_deskknock.conf (edit it!)"; \
	else \
		echo "Keeping existing $(DESTDIR)$(SYSCONFDIR)/pam_deskknock.conf"; \
	fi

uninstall:
	rm -f $(DESTDIR)$(PAM_MODDIR)/pam_deskknock.so
	rm -f $(DESTDIR)$(BINDIR)/deskknock-keygen $(DESTDIR)$(BINDIR)/deskknock-sim-phone $(DESTDIR)$(BINDIR)/deskknock-auth $(DESTDIR)$(BINDIR)/deskknock-setup

clean:
	rm -rf $(BUILD)

-include $(LIB_OBJS:.o=.d) $(PAM_OBJ:.o=.d)
