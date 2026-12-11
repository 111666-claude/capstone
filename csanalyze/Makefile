# Makefile for csanalyze - bounded multi-range analysis driver

include ../functions.mk

.PHONY: clean all

TARGET = csanalyze
SOURCES := csanalyze.c
OBJECTS := $(SOURCES:.c=.o)

CFLAGS += -I../include -I.
CFLAGS += -std=gnu99 -O3 -Wall -Wextra
LDFLAGS += -O3

LIBCAPSTONE = ../libcapstone.a

all: $(TARGET)

$(TARGET): $(LIBCAPSTONE) $(OBJECTS)
ifeq ($(V), 0)
	$(call log,LINK,$@)
	@${CC} $(OBJECTS) $(LIBCAPSTONE) $(LDFLAGS) -o $@
else
	${CC} $(OBJECTS) $(LIBCAPSTONE) $(LDFLAGS) -o $@
endif

$(LIBCAPSTONE):
	@echo "csanalyze: ../libcapstone.a missing; build capstone from the repository root first" >&2
	@exit 1

%.o: %.c
ifeq ($(V), 0)
	$(call log,CC,$@)
	@${CC} $(CFLAGS) -c $< -o $@
else
	${CC} $(CFLAGS) -c $< -o $@
endif

clean:
	${RM} -rf *.o $(TARGET)
	${RM} -f *.d
