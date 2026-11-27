# SPDX-License-Identifier: GPL-3.0-or-later
CC      ?= gcc
CXX     ?= g++
AR      ?= ar
UNAME_S := $(shell uname -s)

CFLAGS   ?= -std=c11 -O2 -Wall -Wextra
CXXFLAGS ?= -std=c++17 -O2 -Wall -Wextra
INCLUDES := -Iinclude -Isrc -Ithird_party/yyjson
SSL_CFLAGS := $(shell pkg-config --cflags openssl 2>/dev/null)
SSL_LIBS   := $(shell pkg-config --libs openssl 2>/dev/null || echo "-lssl -lcrypto")

PLATFORM_CFLAGS :=
PLATFORM_LIBS :=
ifeq ($(UNAME_S),Darwin)
    USB_SRC := src/platform/usb_macos.c
    PLATFORM_LIBS += -framework IOKit -framework CoreFoundation
else ifeq ($(UNAME_S),Linux)
    USB_SRC := src/platform/usb_linux.c
    PLATFORM_CFLAGS += -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE
    PLATFORM_LIBS += -lpthread
else
    USB_SRC := src/platform/usb_bsd.c
    PLATFORM_LIBS += -lpthread
endif

SRCS := \
    src/core/json.c \
    src/core/crypto.c \
    src/core/http.c \
    src/core/pairing.c \
    src/core/credentials.c \
    src/core/client.c \
    src/core/api_transfer.c \
    src/core/api_docs.c \
    src/core/api_viewer.c \
    src/core/api_system.c \
    src/transport/transport_openssl.c \
    src/transport/mdns_discover.c \
    src/transport/mdns_platform.c \
    src/transport/mdns_udp.c \
    src/platform/discovery.c \
    src/platform/paths.c \
    src/platform/usb_common.c \
    $(USB_SRC)

OBJS := $(SRCS:.c=.o)
LIB  := libquaderno.a

CLI_LIB_SRCS := \
    examples/quaderno_cli/cli_core.cpp \
    examples/quaderno_cli/cli_files.cpp \
    examples/quaderno_cli/cli_device.cpp

CLI_SRCS := \
    examples/quaderno_cli/main.cpp \
    $(CLI_LIB_SRCS)

.PHONY: all cli test clean

all: $(LIB)

cli: qd

qd: $(CLI_SRCS) $(LIB)
	$(CXX) $(CXXFLAGS) $(SSL_CFLAGS) $(INCLUDES) $(CLI_SRCS) $(LIB) $(SSL_LIBS) $(PLATFORM_LIBS) -o $@

%.o: %.c
	$(CC) $(CFLAGS) $(PLATFORM_CFLAGS) $(SSL_CFLAGS) $(INCLUDES) -c $< -o $@

$(LIB): $(OBJS)
	$(AR) rcs $@ $^

tests/test_libquaderno: tests/test_libquaderno.c $(LIB)
	$(CC) $(CFLAGS) $(PLATFORM_CFLAGS) $(SSL_CFLAGS) $(INCLUDES) $< $(LIB) $(SSL_LIBS) $(PLATFORM_LIBS) -o $@

tests/test_cpp_wrapper: tests/test_cpp_wrapper.cpp $(LIB)
	$(CXX) $(CXXFLAGS) $(SSL_CFLAGS) $(INCLUDES) $< $(LIB) $(SSL_LIBS) $(PLATFORM_LIBS) -o $@

tests/test_cli_put: tests/test_cli_put.cpp $(CLI_LIB_SRCS) $(LIB)
	$(CXX) $(CXXFLAGS) $(SSL_CFLAGS) $(INCLUDES) -Iexamples/quaderno_cli tests/test_cli_put.cpp $(CLI_LIB_SRCS) $(LIB) $(SSL_LIBS) $(PLATFORM_LIBS) -o $@

test: tests/test_libquaderno tests/test_cpp_wrapper tests/test_cli_put
	./tests/test_libquaderno
	./tests/test_cpp_wrapper
	./tests/test_cli_put

clean:
	rm -f $(OBJS) $(LIB) qd tests/test_libquaderno tests/test_cpp_wrapper tests/test_cli_put
