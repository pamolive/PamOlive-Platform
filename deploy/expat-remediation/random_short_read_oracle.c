/* Test-only short-read witness for CVE-2026-139881. No real device is opened. */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>

#ifndef EXPECT_FIXED
#  error EXPECT_FIXED must be 0 or 1
#endif

static int scenario;
static int reads;
static int opens;
static int closes;

int oracle_open(const char *path, int flags, ...);
ssize_t oracle_read(int fd, void *target, size_t count);
int oracle_close(int fd);

#define open oracle_open
#define read oracle_read
#define close oracle_close
#include "random_dev_urandom.c"
#undef open
#undef read
#undef close

int
oracle_open(const char *path, int flags, ...) {
  if (strcmp(path, "/dev/urandom") != 0 || flags != (O_RDONLY | O_CLOEXEC))
    return -1;
  opens++;
  return 17;
}

ssize_t
oracle_read(int fd, void *target, size_t count) {
  if (fd != 17)
    return -1;
  reads++;
  if (scenario == 1) {
    if (count != 4)
      return -1;
    if (reads == 1) {
      errno = EINTR;
      return -1;
    }
    if (reads == 2) {
      memcpy(target, "WXYZ", 4);
      return 4;
    }
    return -1;
  }
  if (scenario == 2)
    return 0;
  if (reads == 1 && count == 4) {
    memcpy(target, "AB", 2);
    return 2;
  }
  if (reads == 2 && count == 2) {
    memcpy(target, "CD", 2);
    return 2;
  }
  return -1;
}

int
oracle_close(int fd) {
  if (fd != 17)
    return -1;
  closes++;
  return 0;
}

static int
check_short_read(void) {
  char target[4] = {'?', '?', '?', '?'};
  scenario = 0;
  reads = opens = closes = 0;
  const bool result = writeRandomBytes_dev_urandom(target, sizeof(target));
  const int expected_reads = EXPECT_FIXED ? 2 : 1;
  const char *const expected_bytes = EXPECT_FIXED ? "ABCD" : "AB??";
  return result == (bool)EXPECT_FIXED && reads == expected_reads
         && opens == 1 && closes == 1
         && memcmp(target, expected_bytes, sizeof(target)) == 0;
}

static int
check_interrupted_read(void) {
  char target[4] = {'?', '?', '?', '?'};
  scenario = 1;
  reads = opens = closes = 0;
  const bool result = writeRandomBytes_dev_urandom(target, sizeof(target));
  return result && reads == 2 && opens == 1 && closes == 1
         && memcmp(target, "WXYZ", sizeof(target)) == 0;
}

static int
check_end_of_file(void) {
  char target[4] = {'?', '?', '?', '?'};
  scenario = 2;
  reads = opens = closes = 0;
  const bool result = writeRandomBytes_dev_urandom(target, sizeof(target));
  return ! result && reads == 1 && opens == 1 && closes == 1
         && memcmp(target, "????", sizeof(target)) == 0;
}

int
main(void) {
  if (! check_short_read() || ! check_interrupted_read()
      || ! check_end_of_file()) {
    fputs("RANDOM_READ_EXPECTATION_FAILED\n", stderr);
    return 1;
  }
  puts(EXPECT_FIXED ? "SHORT_READ_FIXED" : "SHORT_READ_VULNERABLE");
  return 0;
}
