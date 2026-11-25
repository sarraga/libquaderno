CC      ?= gcc
CXX     ?= g++
AR      ?= ar
UNAME_S := $(shell uname -s)

CFLAGS   ?= -std=c11 -O2 -Wall -Wextra -Werror -D_POSIX_C_SOURCE=200809L
CXXFLAGS ?= -std=c++17 -O2 -Wall -Wextra -Werror
INCLUDES := -Iinclude -Isrc -Ithird_party/yyjson
SSL_CFLAGS := $(shell pkg-config --cflags openssl 2>/dev/null)
SSL_LIBS   := $(shell pkg-config --libs openssl 2>/dev/null || echo "-lssl -lcrypto")

PLATFORM_LIBS :=
ifeq ($(UNAME_S),Darwin)
    USB_SRC := src/platform/usb_macos.c
    PLATFORM_LIBS += -framework IOKit -framework CoreFoundation
else
    USB_SRC := src/platform/usb_linux.c
endif

SRCS := \
    src/core/json.c \
    src/core/crypto.c \
    src/core/http.c \
    src/core/pairing.c \
    src/core/credentials.c \
    src/core/client.c \
    src/core/api.c \
    src/transport/transport_openssl.c \
    src/transport/mdns_udp.c \
    src/platform/discovery.c \
    src/platform/paths.c \
    $(USB_SRC)

OBJS := $(SRCS:.c=.o)
LIB  := libquaderno.a

.PHONY: all test clean

all: $(LIB)

%.o: %.c
	$(CC) $(CFLAGS) $(SSL_CFLAGS) $(INCLUDES) -c $< -o $@

$(LIB): $(OBJS)
	$(AR) rcs $@ $^

tests/test_libquaderno: tests/test_libquaderno.c $(LIB)
	$(CC) $(CFLAGS) $(SSL_CFLAGS) $(INCLUDES) $< $(LIB) $(SSL_LIBS) $(PLATFORM_LIBS) -o $@

tests/test_cpp_wrapper: tests/test_cpp_wrapper.cpp $(LIB)
	$(CXX) $(CXXFLAGS) $(SSL_CFLAGS) $(INCLUDES) $< $(LIB) $(SSL_LIBS) $(PLATFORM_LIBS) -o $@

test: tests/test_libquaderno tests/test_cpp_wrapper
	./tests/test_libquaderno
	./tests/test_cpp_wrapper

clean:
	rm -f $(OBJS) $(LIB) tests/test_libquaderno tests/test_cpp_wrapper
