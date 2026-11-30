CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra
PKG_CONFIG ?= pkg-config

libschnorr.so: schnorr.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -std=c11 -fPIC -shared $(shell $(PKG_CONFIG) --cflags libcrypto) $< -o $@ $(LDFLAGS) $(shell $(PKG_CONFIG) --libs libcrypto)
