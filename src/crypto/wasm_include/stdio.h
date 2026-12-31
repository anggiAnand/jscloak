#ifndef JSCLOAK_WASM_STDIO_H
#define JSCLOAK_WASM_STDIO_H
typedef struct jsc_wasm_FILE FILE;
extern FILE *stdin;
extern FILE *stdout;
extern FILE *stderr;
int printf(const char *format, ...);
int fprintf(FILE *stream, const char *format, ...);
int snprintf(char *buffer, unsigned long size, const char *format, ...);
#endif
