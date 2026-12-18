#ifndef DESKKNOCK_CAPTURE_H
#define DESKKNOCK_CAPTURE_H

#include "deskknock/deskknock.h"

#include <stddef.h>
#include <stdint.h>

typedef struct dk_capture dk_capture_t;

dk_capture_t *dk_capture_create(uint32_t key_code);
void dk_capture_free(dk_capture_t *cap);

/* Add an already-open event source (non-blocking fd). Used by tests. */
int dk_capture_add_fd(dk_capture_t *cap, int fd, int owned);
/* Open all /dev/input/event* devices that support key_code without grabbing
 * them. Returns the number of devices added, or -1 on allocation failure. */
int dk_capture_open_devices(dk_capture_t *cap, int debug);

size_t dk_capture_nfds(const dk_capture_t *cap);
int dk_capture_fd(const dk_capture_t *cap, size_t idx);

void dk_capture_reset(dk_capture_t *cap);
/* Drain events from fd and record KEY press events with event timestamps.
 * now_ms is a CLOCK_MONOTONIC fallback when the event has no timestamp. */
void dk_capture_handle_fd(dk_capture_t *cap, int fd, uint64_t now_ms);

const uint32_t *dk_capture_deltas(const dk_capture_t *cap);
size_t dk_capture_count(const dk_capture_t *cap);
int dk_capture_overflowed(const dk_capture_t *cap);
/* 1 if the user pressed Escape (KEY_ESC) while capturing; abort early. */
int dk_capture_aborted(const dk_capture_t *cap);
/* 1 if the first key press during capture was not the configured knock key. */
int dk_capture_unexpected_key(const dk_capture_t *cap);

#endif
