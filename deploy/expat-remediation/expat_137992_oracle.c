/* Test-only bounded witness for CVE-2026-137992. Never installed in runtime. */
#include <expat.h>
#include <assert.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>

/* Injected in the same pinned source position in both test-only builds. */
extern size_t pamolive_oracle_default_att_highwater;
static unsigned elements;
static unsigned attributes;

static void XMLCALL
start(void *userData, const XML_Char *name, const XML_Char **atts) {
  (void)userData;
  assert(strcmp(name, "r") == 0);
  elements += 1;
  for (; *atts; atts += 2)
    attributes += 1;
}

static void
parse(XML_Parser parser, const char *part, int final) {
  assert(XML_Parse(parser, part, (int)strlen(part), final) == XML_STATUS_OK);
}

int
main(int argc, char **argv) {
  const struct rlimit cpu = {3, 3};
  const struct rlimit memory = {128UL * 1024 * 1024, 128UL * 1024 * 1024};
  assert(setrlimit(RLIMIT_CPU, &cpu) == 0);
  assert(setrlimit(RLIMIT_AS, &memory) == 0);
  assert(argc == 2);
  const unsigned n = (unsigned)strtoul(argv[1], NULL, 10);
  assert(n == 16 || n == 256);
  assert(strcmp(XML_ExpatVersion(), "expat_2.10.0") == 0);
  XML_Parser parser = XML_ParserCreate(NULL);
  assert(parser != NULL);
  XML_SetStartElementHandler(parser, start);
  parse(parser, "<!DOCTYPE r [", 0);
  for (unsigned i = 0; i < n; ++i)
    parse(parser, "<!ATTLIST r a CDATA #IMPLIED>", 0);
  parse(parser, "]><r/>", 1);
  assert(elements == 1 && attributes == 0);
  printf("{\"n\":%u,\"highwater\":%zu,\"elements\":%u,\"attributes\":%u}\n",
         n, pamolive_oracle_default_att_highwater, elements, attributes);
  XML_ParserFree(parser);
  return 0;
}
