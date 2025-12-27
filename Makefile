# Makefile - builds cshark from cshark_phase1.c (your Phase1 file) and
# cshark_phase2.c (this new Layer2 decoder).
CC = gcc
CFLAGS = -O2 -Wall -Wextra -pthread

# Try pkg-config first (recommended)
PKG_CFLAGS := $(shell pkg-config --cflags libpcap 2>/dev/null)
PKG_LIBS   := $(shell pkg-config --libs  libpcap 2>/dev/null)

ifeq ($(PKG_CFLAGS),)
	BREW_PREFIX := $(shell brew --prefix 2>/dev/null)
	ifneq ($(BREW_PREFIX),)
		CFLAGS += -I$(BREW_PREFIX)/include
		LDFLAGS = -L$(BREW_PREFIX)/lib -lpcap
	else
		LDFLAGS = -lpcap
	endif
else
	CFLAGS += $(PKG_CFLAGS)
	LDFLAGS = $(PKG_LIBS)
endif

SRCS = cshark_phase1.c cshark_phase2.c cshark_phase2_l3.c cshark_phase2_l4.c cshark_phase2_l7.c cshark_phase3.c cshark_signals.c cshark_capture.c cshark_store.c cshark_inspect.c
OBJS = $(SRCS:.c=.o)

all: cshark

cshark: $(SRCS)
	$(CC) $(CFLAGS) -o $@ $(SRCS) $(LDFLAGS)

clean:
	rm -f cshark $(OBJS)
