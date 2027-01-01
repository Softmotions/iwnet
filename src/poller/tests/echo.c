// Echo stdin or the inherited data channel back to the process test.
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#ifdef _WIN32
#include <windows.h>
#endif

int main(int argc, char const *argv[]) {
#ifdef _WIN32
  if (argc == 4 && strcmp(argv[1], "-data") == 0) {
    HANDLE r = (HANDLE) (intptr_t) atoi(argv[2]);
    HANDLE w = (HANDLE) (intptr_t) atoi(argv[3]);
    char buf[128];
    DWORD nr, nw;
    while (ReadFile(r, buf, sizeof(buf), &nr, 0) && nr) {
      if (!WriteFile(w, buf, nr, &nw, 0) || nw != nr) {
        return 1;
      }
    }
    return GetLastError() == ERROR_BROKEN_PIPE ? 0 : 1;
  }
#endif
  FILE *in = stdin;
  FILE *out = stdout;

  for (int c = 1; c < argc; ++c) {
    if (strcmp(argv[c], "-stderr") == 0) {
      out = stderr;
    }
  }

  int ch = 0;
  while ((ch = fgetc(in)) != EOF) {
    fputc(ch, out);
  }
  fflush(out);
  //sleep(1);
  return 0;
}
