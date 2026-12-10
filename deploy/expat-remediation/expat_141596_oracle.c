/* Test-only bounded witness for CVE-2026-141596. Never installed in runtime. */
#define _GNU_SOURCE
#include <expat_config.h>
#include <expat.h>

#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>

#if !defined(XML_GE) || XML_GE != 1
#  error "CVE-2026-141596 oracle requires XML_GE=1"
#endif

enum { MAX_CALLBACK_TEXT = 64, MAX_RESUMES = 64 };

struct observation {
  XML_Parser parser;
  char text[MAX_CALLBACK_TEXT];
  size_t used;
  unsigned callbacks;
  int callback_failed;
};

static void XMLCALL
collect_and_suspend(void *user_data, const XML_Char *characters, int length) {
  struct observation *const seen = (struct observation *)user_data;
  if (length < 0 || seen->callbacks >= MAX_RESUMES
      || (size_t)length >= sizeof(seen->text) - seen->used) {
    seen->callback_failed = 1;
    (void)XML_StopParser(seen->parser, XML_FALSE);
    return;
  }
  for (int i = 0; i < length; ++i) {
    const unsigned int unit = (unsigned int)characters[i];
    if (unit > 127) {
      seen->callback_failed = 1;
      (void)XML_StopParser(seen->parser, XML_FALSE);
      return;
    }
    seen->text[seen->used++] = (char)unit;
  }
  seen->text[seen->used] = '\0';
  seen->callbacks++;
  if (XML_StopParser(seen->parser, XML_TRUE) != XML_STATUS_OK)
    seen->callback_failed = 1;
}

static void
die(const char *which, const char *why) {
  fprintf(stderr, "CVE-2026-141596 %s: %s\n", which, why);
  exit(1);
}

static const char *
loaded_library(void) {
  Dl_info info = {0};
  void *const symbol = dlsym(RTLD_DEFAULT, "XML_Parse");
  if (!symbol || dladdr(symbol, &info) == 0 || !info.dli_fname)
    die("library", "XML_Parse location unavailable");
  const char *const path = info.dli_fname;
  size_t length = 0;
  if (path[0] != '/')
    die("library", "XML_Parse location is not absolute");
  while (length < 384 && path[length] != '\0') {
    const unsigned char c = (unsigned char)path[length++];
    if (! ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
           || (c >= '0' && c <= '9') || c == '/' || c == '_' || c == '-'
           || c == '.'))
      die("library", "XML_Parse location is not JSON-safe");
  }
  if (length == 384)
    die("library", "XML_Parse location exceeds path bound");
  return path;
}

static void
run_case(const char *which, const char *document, size_t document_size,
         const char *expected_text, enum XML_Status expected_status,
         enum XML_Error expected_error) {
  struct observation seen = {0};
  if (document_size > 256)
    die(which, "fixture exceeds input bound");
  seen.parser = XML_ParserCreate(NULL);
  if (!seen.parser)
    die(which, "parser allocation failed");
  XML_SetUserData(seen.parser, &seen);
  XML_SetCharacterDataHandler(seen.parser, collect_and_suspend);

  enum XML_Status status
      = XML_Parse(seen.parser, document, (int)document_size, XML_TRUE);
  unsigned resumes = 0;
  while (status == XML_STATUS_SUSPENDED) {
    if (resumes >= MAX_RESUMES)
      die(which, "resume bound exceeded");
    resumes++;
    status = XML_ResumeParser(seen.parser);
  }
  if (seen.callback_failed || seen.callbacks == 0 || seen.callbacks != resumes)
    die(which, "callback or suspension mismatch");
  if (status != expected_status || XML_GetErrorCode(seen.parser) != expected_error)
    die(which, "parser status or error mismatch");
  if (strcmp(seen.text, expected_text) != 0)
    die(which, "callback text mismatch");
  XML_ParserFree(seen.parser);
}

int
main(int argc, char **argv) {
  const struct rlimit cpu = {3, 3};
  const struct rlimit memory = {128UL * 1024 * 1024, 128UL * 1024 * 1024};
  if (argc != 1 || argv == NULL)
    die("invocation", "expected no arguments");
  if (setrlimit(RLIMIT_CPU, &cpu) != 0 || setrlimit(RLIMIT_AS, &memory) != 0)
    die("invocation", "resource limits unavailable");
  if (strcmp(XML_ExpatVersion(), "expat_2.10.0") != 0)
    die("invocation", "unexpected Expat version");
  const char *const library = loaded_library();

  static const char wellformed[]
      = "<!DOCTYPE doc [\n"
        "  <!ENTITY ge 'a<![CDATA[bZ]]>c<![CDATA[d]]>e<![CDATA[fZ]]>g'>\n"
        "]>\n"
        "<doc>&ge;</doc>\n";
  static const char malformed[] = "<!DOCTYPE doc [\n"
                                  "  <!ENTITY ge 'a<![CDATA[bZ'>\n"
                                  "]>\n"
                                  "<doc>&ge;</doc>\n";

  run_case("wellformed", wellformed, sizeof(wellformed) - 1, "abZcdefZg",
           XML_STATUS_OK, XML_ERROR_NONE);
  run_case("malformed", malformed, sizeof(malformed) - 1, "abZ",
           XML_STATUS_ERROR, XML_ERROR_UNCLOSED_CDATA_SECTION);
  printf("{\"wellformed\":{\"status\":\"ok\",\"error\":\"none\",\"text\":\"abZcdefZg\"},\"malformed\":{\"status\":\"error\",\"error\":\"unclosed_cdata_section\",\"text\":\"abZ\"},\"library\":\"%s\"}\n", library);
  return 0;
}
