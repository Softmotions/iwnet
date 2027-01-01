// Windows implementation of the process management module.
//
// Uses CreateProcessA with inheritable anonymous pipes for the child stdio and
// data channels. Dedicated threads feed the output callbacks and drain the
// input queues, so the poller event loop is not involved in process I/O.

#include "iwn_proc.h"
#include "iwn_poller.h"

#include <iowow/basedefs.h>
#include <iowow/iwlog.h>
#include <iowow/iwp.h>
#include <iowow/iwth.h>
#include <iowow/iwhmap.h>
#include <iowow/iwutils.h>
#include <iowow/iwpool.h>
#include <iowow/iwxstr.h>
#include <iowow/iwarr.h>

#include <limits.h>
#include <sys/types.h>
#include <windows.h>
#include <pthread.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

enum {
  FDS_STDOUT  = 0,
  FDS_STDERR  = 1,
  FDS_STDIN   = 2,
  FDS_DATAOUT = 3,
  FDS_DATAIN  = 4,
};

struct proc {
  // The leading fields must match struct iwn_proc_ctx.
  pid_t pid;
  int   wstatus;
  void *user_data;

  int   refs;
  char *path;
  struct iwulist       argl;
  struct iwpool       *pool;
  struct iwn_proc_spec spec;

  HANDLE process;
  HANDLE job;
  int    killed_signal;

  HANDLE    fds[5]; // {stdout_read, stderr_read, stdin_write, dataout_read, datain_write}
  iwn_fd_t  poller_keepalive_fd;
  pthread_t th_stdin;
  pthread_t th_datain;
  bool      th_stdin_started;
  bool      th_datain_started;
  bool      stopping;

  struct iwxstr  *buf_stdin;
  struct iwxstr  *buf_datain;
  pthread_mutex_t mtx;
  pthread_cond_t  cond;
};

static_assert(offsetof(struct proc, pid) == offsetof(struct iwn_proc_ctx, pid),
              "struct proc must extend struct iwn_proc_ctx");
static_assert(offsetof(struct proc, wstatus) == offsetof(struct iwn_proc_ctx, wstatus),
              "struct proc must extend struct iwn_proc_ctx");
static_assert(offsetof(struct proc, user_data) == offsetof(struct iwn_proc_ctx, user_data),
              "struct proc must extend struct iwn_proc_ctx");

static struct {
  struct iwhmap  *map; // pid -> struct proc*
  pthread_mutex_t mtx;
  pthread_mutex_t spawn_mtx;
  pthread_cond_t  cond;
  bool disposing;
} cc = {
  .mtx = PTHREAD_MUTEX_INITIALIZER,
  .spawn_mtx = PTHREAD_MUTEX_INITIALIZER,
  .cond = PTHREAD_COND_INITIALIZER,
};

static void _proc_destroy(struct proc *proc);

static void _kv_free(void *key, void *val) {
  (void) key;
  _proc_destroy(val);
}

static void _writers_stop(struct proc *proc);

static void _proc_destroy(struct proc *proc) {
  if (!proc) {
    return;
  }
  _writers_stop(proc);
  if (proc->poller_keepalive_fd != 0 && proc->spec.poller) {
    iwn_poller_remove(proc->spec.poller, proc->poller_keepalive_fd);
    proc->poller_keepalive_fd = 0;
  }
  if (proc->process && proc->process != INVALID_HANDLE_VALUE) {
    CloseHandle(proc->process);
    proc->process = 0;
  }
  if (proc->job) {
    CloseHandle(proc->job);
    proc->job = 0;
  }
  for (int i = 0; i < 5; ++i) {
    if (proc->fds[i] && proc->fds[i] != INVALID_HANDLE_VALUE) {
      CloseHandle(proc->fds[i]);
      proc->fds[i] = 0;
    }
  }
  iwxstr_destroy(proc->buf_stdin);
  iwxstr_destroy(proc->buf_datain);
  iwulist_destroy_keep(&proc->argl);
  pthread_cond_destroy(&proc->cond);
  pthread_mutex_destroy(&proc->mtx);
  iwpool_destroy(proc->pool);
}

static iwrc _init_lk(void) {
  iwrc rc = 0;
  if (!cc.map) {
    RCB(finish, cc.map = iwhmap_create_u32(_kv_free));
    cc.disposing = false;
  }
finish:
  return rc;
}

static iwrc _proc_add(struct proc *proc) {
  iwrc rc = 0;
  pthread_mutex_lock(&cc.mtx);
  RCC(rc, finish, _init_lk());
  proc->refs = 1;
  RCC(rc, finish, iwhmap_put_u32(cc.map, proc->pid, proc));
  pthread_cond_broadcast(&cc.cond);
finish:
  pthread_mutex_unlock(&cc.mtx);
  return rc;
}

static struct proc* _proc_ref(pid_t pid) {
  struct proc *proc;
  pthread_mutex_lock(&cc.mtx);
  proc = cc.map ? iwhmap_get_u32(cc.map, pid) : 0;
  if (proc) {
    if (proc->refs == 0) {
      proc = 0;
    } else {
      proc->refs++;
    }
  }
  pthread_mutex_unlock(&cc.mtx);
  return proc;
}

static void _proc_unref(pid_t pid) {
  struct proc *proc = 0;
  pthread_mutex_lock(&cc.mtx);
  proc = cc.map ? iwhmap_get_u32(cc.map, pid) : 0;
  if (!proc || proc->refs == 0) {
    pthread_mutex_unlock(&cc.mtx);
    return;
  }
  proc->refs--;
  if (proc->refs > 0) {
    pthread_mutex_unlock(&cc.mtx);
    return;
  }
  pthread_mutex_unlock(&cc.mtx);

  if (proc->spec.on_exit) {
    proc->spec.on_exit((const struct iwn_proc_ctx*) proc);
  }

  pthread_mutex_lock(&cc.mtx);
  if (!cc.map || !iwhmap_get_u32(cc.map, pid)) {
    pthread_mutex_unlock(&cc.mtx);
    return;
  }
  iwhmap_remove_u32(cc.map, pid);
  if (cc.disposing && !iwhmap_count(cc.map)) {
    iwhmap_destroy(cc.map);
    cc.map = 0;
  }
  pthread_cond_broadcast(&cc.cond);
  pthread_mutex_unlock(&cc.mtx);
}

static bool _job_active(HANDLE job) {
  if (!job) {
    return false;
  }
  JOBOBJECT_BASIC_ACCOUNTING_INFORMATION info;
  if (!QueryInformationJobObject(job, JobObjectBasicAccountingInformation, &info, sizeof(info), 0)) {
    return false;
  }
  return info.ActiveProcesses > 0;
}

static iwrc _io_pipe(HANDLE *parent, HANDLE *child, bool input) {
  SECURITY_ATTRIBUTES sa = { .nLength = sizeof(sa), .bInheritHandle = TRUE };
  HANDLE r, w;
  if (!CreatePipe(&r, &w, &sa, 0)) {
    return iwrc_set_werror(IW_ERROR_IO_ERRNO, GetLastError());
  }
  *parent = input ? w : r;
  *child = input ? r : w;
  if (!SetHandleInformation(*parent, HANDLE_FLAG_INHERIT, 0)) {
    return iwrc_set_werror(IW_ERROR_IO_ERRNO, GetLastError());
  }
  return 0;
}

static void _io_close(HANDLE *h) {
  if (*h && *h != INVALID_HANDLE_VALUE) {
    CloseHandle(*h);
  }
  *h = 0;
}

struct reader_ctx {
  struct proc *proc;
  HANDLE       handle;
  int kind;
};

static void* _reader_fn(void *arg) {
  struct reader_ctx *ctx = arg;
  struct proc *proc = ctx->proc;
  HANDLE h = ctx->handle;
  pid_t pid = proc->pid;
  pthread_detach(pthread_self());
  char buf[4096 + 1];
  while (true) {
    DWORD rd = 0;
    BOOL ok = ReadFile(h, buf, 4096, &rd, 0);
    if (!ok || rd == 0) {
      break;
    }
    while (rd < 4096) {
      DWORD avail = 0;
      if (!PeekNamedPipe(h, 0, 0, 0, &avail, 0) || avail == 0) {
        break;
      }
      DWORD want = 4096 - rd;
      if (want > avail) {
        want = avail;
      }
      DWORD rd2 = 0;
      if (!ReadFile(h, buf + rd, want, &rd2, 0) || rd2 == 0) {
        break;
      }
      rd += rd2;
    }
    buf[rd] = '\0';
    switch (ctx->kind) {
      case FDS_STDOUT:
        if (proc->spec.on_stdout) {
          proc->spec.on_stdout((const struct iwn_proc_ctx*) proc, buf, rd);
        }
        break;
      case FDS_STDERR:
        if (proc->spec.on_stderr) {
          proc->spec.on_stderr((const struct iwn_proc_ctx*) proc, buf, rd);
        }
        break;
      case FDS_DATAOUT:
        if (proc->spec.on_dataout) {
          proc->spec.on_dataout((const struct iwn_proc_ctx*) proc, buf, rd);
        }
        break;
    }
  }
  if (h && h != INVALID_HANDLE_VALUE) {
    CloseHandle(h);
  }
  free(ctx);
  _proc_unref(pid);
  return 0;
}

static iwrc _reader_start(struct proc *proc, int kind) {
  if (!proc->fds[kind]) {
    return 0;
  }
  struct reader_ctx *ctx = malloc(sizeof(*ctx));
  if (!ctx) {
    return iwrc_set_errno(IW_ERROR_ALLOC, errno);
  }
  ctx->proc = proc;
  ctx->handle = proc->fds[kind];
  ctx->kind = kind;
  proc->fds[kind] = 0;
  _proc_ref(proc->pid);
  pthread_t th;
  int rci = pthread_create(&th, 0, _reader_fn, ctx);
  if (rci) {
    _proc_unref(proc->pid);
    _io_close(&ctx->handle);
    free(ctx);
    return iwrc_set_errno(IW_ERROR_THREADING_ERRNO, rci);
  }
  return 0;
}

struct writer_ctx {
  struct proc *proc;
  int kind; // FDS_STDIN or FDS_DATAIN
};

static void* _writer_thread(void *arg) {
  struct writer_ctx *ctx = arg;
  struct proc *proc = ctx->proc;
  int kind = ctx->kind;
  struct iwxstr **pbuf = kind == FDS_STDIN ? &proc->buf_stdin : &proc->buf_datain;
  char chunk[4096];

  pthread_mutex_lock(&proc->mtx);
  while (!proc->stopping) {
    struct iwxstr *buf = *pbuf;
    if (!buf || !iwxstr_size(buf)) {
      if (buf && iwxstr_user_data_get(buf)) {
        break;
      }
      pthread_cond_wait(&proc->cond, &proc->mtx);
      continue;
    }
    // A full pipe must not block producers or the other channel.
    size_t len = MIN(iwxstr_size(buf), sizeof(chunk));
    memcpy(chunk, iwxstr_ptr(buf), len);
    pthread_mutex_unlock(&proc->mtx);
    DWORD wr = 0;
    BOOL ok = WriteFile(proc->fds[kind], chunk, (DWORD) len, &wr, 0);
    pthread_mutex_lock(&proc->mtx);
    if (!ok || !wr) {
      break;
    }
    iwxstr_shift(buf, wr);
  }
  _io_close(&proc->fds[kind]);
  pthread_mutex_unlock(&proc->mtx);
  free(ctx);
  return 0;
}

static iwrc _writer_start(struct proc *proc, int kind) {
  if (!proc->fds[kind]) {
    return 0;
  }
  struct writer_ctx *ctx = malloc(sizeof(*ctx));
  if (!ctx) {
    return iwrc_set_errno(IW_ERROR_ALLOC, errno);
  }
  ctx->proc = proc;
  ctx->kind = kind;
  pthread_t th;
  int rci = pthread_create(&th, 0, _writer_thread, ctx);
  if (rci) {
    free(ctx);
    return iwrc_set_errno(IW_ERROR_THREADING_ERRNO, rci);
  }
  if (kind == FDS_STDIN) {
    proc->th_stdin = th;
    proc->th_stdin_started = true;
  } else {
    proc->th_datain = th;
    proc->th_datain_started = true;
  }
  return 0;
}

static void _writers_stop(struct proc *proc) {
  pthread_mutex_lock(&proc->mtx);
  proc->stopping = true;
  pthread_cond_broadcast(&proc->cond);
  pthread_mutex_unlock(&proc->mtx);
  if (proc->th_stdin_started) {
    pthread_join(proc->th_stdin, 0);
    proc->th_stdin_started = false;
  }
  if (proc->th_datain_started) {
    pthread_join(proc->th_datain, 0);
    proc->th_datain_started = false;
  }
}

static void* _waiter_fn(void *arg) {
  struct proc *proc = arg;
  pid_t pid = proc->pid;
  pthread_detach(pthread_self());
  HANDLE process = proc->process;
  WaitForSingleObject(process, INFINITE);
  DWORD code = 0;
  GetExitCodeProcess(process, &code);

  pthread_mutex_lock(&cc.mtx);
  int sig = proc->killed_signal;
  int wstatus = sig ? (sig & 0x7f) : (int) ((code & 0xff) << 8);

  proc->wstatus = wstatus;
  pthread_cond_broadcast(&cc.cond);
  pthread_mutex_unlock(&cc.mtx);

  _writers_stop(proc);

  // Keep the process registered until its job group has no active members.
  if (proc->job) {
    while (_job_active(proc->job)) {
      Sleep(50);
    }
  }
  _proc_unref(pid);
  return 0;
}

static void _fork_child_cmd_arg_append(struct iwn_proc_fork_child_ctx *fcc, const char *arg) {
  struct proc *proc = (void*) fcc->ctx;
  if (arg) {
    char *v = iwpool_strdup2(proc->pool, arg);
    if (v) {
      iwulist_push(&proc->argl, &v);
    }
  }
}

static void _fork_child_cmd_arg_replace(struct iwn_proc_fork_child_ctx *fcc, const char *arg, const char *replace) {
  if (!arg || !replace) {
    return;
  }
  struct proc *proc = (void*) fcc->ctx;
  struct iwulist *list = &proc->argl;
  for (int i = 0, l = iwulist_length(list); i < l; ++i) {
    const char **item = iwulist_at2(list, i);
    if (strcmp(*item, arg) == 0) {
      char *v = iwpool_strdup2(proc->pool, replace);
      if (v) {
        *item = v;
      }
      break;
    }
  }
}

static int _arg_needs_quotes(const char *a) {
  if (*a == '\0') {
    return 1;
  }
  for ( ; *a; ++a) {
    if (strchr(" \t\n\v\"", *a)) {
      return 1;
    }
  }
  return 0;
}

static void _cmdline_append_arg(struct iwxstr *xstr, const char *arg) {
  if (iwxstr_size(xstr) > 0) {
    iwxstr_cat(xstr, " ", 1);
  }
  if (!_arg_needs_quotes(arg)) {
    iwxstr_cat2(xstr, arg);
    return;
  }
  iwxstr_cat(xstr, "\"", 1);
  size_t bs = 0;
  for (const char *p = arg; *p; ++p) {
    if (*p == '\\') {
      ++bs;
      continue;
    }
    if (*p == '"') {
      for (size_t i = 0; i < bs * 2 + 1; ++i) {
        iwxstr_cat(xstr, "\\", 1);
      }
      bs = 0;
      iwxstr_cat(xstr, "\"", 1);
      continue;
    }
    for (size_t i = 0; i < bs; ++i) {
      iwxstr_cat(xstr, "\\", 1);
    }
    bs = 0;
    iwxstr_cat(xstr, p, 1);
  }
  for (size_t i = 0; i < bs * 2; ++i) {
    iwxstr_cat(xstr, "\\", 1);
  }
  iwxstr_cat(xstr, "\"", 1);
}

static char* _env_block_create(struct proc *proc, const char **env) {
  int n = 0;
  while (env && env[n]) {
    ++n;
  }
  if (!n) {
    return env ? iwpool_calloc(2, proc->pool) : 0;
  }
  size_t total = 1;
  for (int i = 0; i < n; ++i) {
    total += strlen(env[i]) + 1;
  }
  char **sorted = iwpool_alloc((size_t) (n + 1) * sizeof(char*), proc->pool);
  if (!sorted) {
    return 0;
  }
  for (int i = 0; i < n; ++i) {
    sorted[i] = iwpool_strdup2(proc->pool, env[i]);
    if (!sorted[i]) {
      return 0;
    }
  }
  sorted[n] = 0;
  // Case-insensitive insertion sort: Windows expects a sorted environment block.
  for (int i = 1; i < n; ++i) {
    char *key = sorted[i];
    int j = i - 1;
    while (j >= 0 && strcasecmp(sorted[j], key) > 0) {
      sorted[j + 1] = sorted[j];
      --j;
    }
    sorted[j + 1] = key;
  }
  char *block = iwpool_alloc(total, proc->pool);
  if (!block) {
    return 0;
  }
  char *wp = block;
  for (int i = 0; i < n; ++i) {
    size_t l = strlen(sorted[i]) + 1;
    memcpy(wp, sorted[i], l);
    wp += l;
  }
  *wp++ = 0;
  return block;
}

static void _child_handles_close(
  HANDLE *child_stdout, HANDLE *child_stderr, HANDLE *child_stdin,
  HANDLE *child_dataout, HANDLE *child_datain) {
  if (child_stdout && *child_stdout) {
    _io_close(child_stdout);
  }
  if (child_stderr && *child_stderr) {
    _io_close(child_stderr);
  }
  if (child_stdin && *child_stdin) {
    _io_close(child_stdin);
  }
  if (child_dataout && *child_dataout) {
    _io_close(child_dataout);
  }
  if (child_datain && *child_datain) {
    _io_close(child_datain);
  }
}

iwrc iwn_proc_spawn(const struct iwn_proc_spec *spec, pid_t *out_pid) {
  iwrc rc = 0;
  if (!spec || !spec->path || !spec->poller || !out_pid) {
    return IW_ERROR_INVALID_ARGS;
  }
  *out_pid = -1;

  struct iwpool *pool = iwpool_create(sizeof(struct proc));
  if (!pool) {
    return iwrc_set_errno(IW_ERROR_ALLOC, errno);
  }
  struct proc *proc = iwpool_calloc(sizeof(*proc), pool);
  if (!proc) {
    iwpool_destroy(pool);
    return iwrc_set_errno(IW_ERROR_ALLOC, errno);
  }
  rc = iwulist_init(&proc->argl, 8, sizeof(char*));
  if (rc) {
    iwpool_destroy(pool);
    return rc;
  }
  pthread_mutex_init(&proc->mtx, 0);
  pthread_cond_init(&proc->cond, 0);
  proc->pool = pool;
  proc->pid = -1;
  proc->wstatus = -1;
  proc->user_data = spec->user_data;
  memcpy(&proc->spec, spec, sizeof(*spec));
  proc->process = 0;
  proc->job = 0;
  proc->poller_keepalive_fd = 0;

  HANDLE child_stdout = 0, child_stderr = 0, child_stdin = 0;
  HANDLE child_dataout = 0, child_datain = 0;
  HANDLE job = 0;
  PROCESS_INFORMATION pi = { 0 };
  struct iwxstr *xstr = 0;
  bool added = false;

  int rci = pthread_mutex_lock(&cc.spawn_mtx);
  if (rci) {
    _proc_destroy(proc);
    return iwrc_set_errno(IW_ERROR_THREADING_ERRNO, rci);
  }

  RCB(finish, proc->path = iwpool_strdup(pool, spec->path, &rc));
  RCGO(rc, finish);

  RCC(rc, finish, iwulist_push(&proc->argl, &proc->path));
  if (spec->args) {
    for (const char **v = spec->args; *v; ++v) {
      RCC(rc, finish, iwulist_push(&proc->argl, v));
    }
  }

  if (spec->on_stdout) {
    RCC(rc, finish, _io_pipe(&proc->fds[FDS_STDOUT], &child_stdout, false));
  }
  if (spec->on_stderr) {
    RCC(rc, finish, _io_pipe(&proc->fds[FDS_STDERR], &child_stderr, false));
  }
  if (spec->write_stdin) {
    RCC(rc, finish, _io_pipe(&proc->fds[FDS_STDIN], &child_stdin, true));
  }
  if (spec->on_dataout) {
    RCC(rc, finish, _io_pipe(&proc->fds[FDS_DATAOUT], &child_dataout, false));
  }
  if (spec->write_datain) {
    RCC(rc, finish, _io_pipe(&proc->fds[FDS_DATAIN], &child_datain, true));
  }

  if (spec->on_fork_child) {
    struct iwn_proc_fork_child_ctx fcc = {
      .ctx = (void*) proc,
      .comm_fds = { 0 },
      .cmd_arg_append = _fork_child_cmd_arg_append,
      .cmd_arg_replace = _fork_child_cmd_arg_replace,
    };
    HANDLE ends[] = { proc->fds[FDS_DATAOUT], child_dataout, child_datain, proc->fds[FDS_DATAIN] };
    for (int i = 0; i < 4; ++i) {
      if ((uintptr_t) ends[i] > INT_MAX) {
        rc = IW_ERROR_OVERFLOW;
        goto finish;
      }
      fcc.comm_fds[i] = ends[i] ? (int) (intptr_t) ends[i] : -1;
    }
    RCC(rc, finish, spec->on_fork_child(&fcc));
  }

  xstr = iwxstr_create_empty();
  if (!xstr) {
    rc = iwrc_set_errno(IW_ERROR_ALLOC, errno);
    goto finish;
  }

  int argc = iwulist_length(&proc->argl);
  for (int i = 0; i < argc; ++i) {
    const char *arg = *(char**) iwulist_get(&proc->argl, i);
    _cmdline_append_arg(xstr, arg);
  }
  if (!argc) {
    _cmdline_append_arg(xstr, proc->path);
  }

  char *env_block = _env_block_create(proc, spec->env);
  if (spec->env && !env_block) {
    rc = iwrc_set_errno(IW_ERROR_ALLOC, errno);
    goto finish;
  }

  if (spec->kill_process_group) {
    job = CreateJobObjectA(0, 0);
    if (!job) {
      rc = iwrc_set_werror(IW_ERROR_IO_ERRNO, GetLastError());
      goto finish;
    }
  }

  STARTUPINFOA si;
  ZeroMemory(&si, sizeof(si));
  si.cb = sizeof(si);
  si.dwFlags = STARTF_USESTDHANDLES;
  si.hStdInput = child_stdin ? child_stdin : GetStdHandle(STD_INPUT_HANDLE);
  si.hStdOutput = child_stdout ? child_stdout : GetStdHandle(STD_OUTPUT_HANDLE);
  si.hStdError = child_stderr ? child_stderr : GetStdHandle(STD_ERROR_HANDLE);

  DWORD flags = 0;
  if (job) {
    flags |= CREATE_SUSPENDED;
  }
  char *cmdline = iwxstr_ptr(xstr);
  BOOL ok = CreateProcessA(
    spec->find_executable_in_path ? 0 : proc->path,
    cmdline,
    0, 0, TRUE, flags, (LPVOID) env_block, 0, &si, &pi);

  if (!ok) {
    DWORD werr = GetLastError();
    rc = iwrc_set_werror(IW_ERROR_IO_ERRNO, werr);
    iwlog_ecode_error(rc, "proc | CreateProcess failed: %s", proc->path);
    goto finish;
  }

  proc->process = pi.hProcess;
  if (job) {
    if (!AssignProcessToJobObject(job, pi.hProcess) || ResumeThread(pi.hThread) == (DWORD) -1) {
      rc = iwrc_set_werror(IW_ERROR_IO_ERRNO, GetLastError());
      goto finish;
    }
    proc->job = job;
    job = 0;
  }
  CloseHandle(pi.hThread);
  pi.hThread = 0;

  proc->pid = (pid_t) pi.dwProcessId;
  *out_pid = proc->pid;

  RCC(rc, finish, _proc_add(proc));
  added = true;

  if (spec->on_stdout || spec->on_stderr || spec->on_dataout || spec->write_stdin || spec->write_datain) {
    RCC(rc, finish, iwn_poller_add2(&(struct iwn_poller_task) {
      .poller = spec->poller,
      .events = IWN_POLLTIMEOUT,
      .timeout = 0x7fffffffL,
      .user_data = proc,
    }, &proc->poller_keepalive_fd));
  }

  if (spec->on_fork_parent) {
    RCC(rc, finish, spec->on_fork_parent((const struct iwn_proc_ctx*) proc, proc->pid));
  }

  // Transfer the initial reference to the waiter only after all I/O is set up.
  RCC(rc, finish, _writer_start(proc, FDS_STDIN));
  RCC(rc, finish, _writer_start(proc, FDS_DATAIN));
  RCC(rc, finish, _reader_start(proc, FDS_STDOUT));
  RCC(rc, finish, _reader_start(proc, FDS_STDERR));
  RCC(rc, finish, _reader_start(proc, FDS_DATAOUT));
  pthread_t waiter;
  RCT(finish, pthread_create(&waiter, 0, _waiter_fn, proc));

finish:
  _child_handles_close(&child_stdout, &child_stderr, &child_stdin, &child_dataout, &child_datain);
  pthread_mutex_unlock(&cc.spawn_mtx);
  if (xstr) {
    iwxstr_destroy(xstr);
  }
  if (job) {
    CloseHandle(job);
  }
  if (rc) {
    if (proc->job) {
      TerminateJobObject(proc->job, 1);
    } else if (proc->process) {
      TerminateProcess(proc->process, 1);
    }
    if (pi.hThread) {
      CloseHandle(pi.hThread);
    }
    if (added) {
      proc->spec.on_exit = 0;
      _proc_unref(proc->pid);
    } else {
      _proc_destroy(proc);
    }
    *out_pid = -1;
  }
  return rc;
}

static struct proc* _proc_lookup_locked(pid_t pid) {
  struct proc *proc = cc.map ? iwhmap_get_u32(cc.map, pid) : 0;
  if (proc && proc->refs == 0) {
    proc = 0;
  }
  return proc;
}

iwrc iwn_proc_wait(pid_t pid) {
  pthread_mutex_lock(&cc.mtx);
  while (cc.map && iwhmap_get_u32(cc.map, pid)) {
    pthread_cond_wait(&cc.cond, &cc.mtx);
  }
  pthread_mutex_unlock(&cc.mtx);
  return 0;
}

iwrc iwn_proc_wait_fast(pid_t pid) {
  pthread_mutex_lock(&cc.mtx);
  while (cc.map) {
    struct proc *proc = iwhmap_get_u32(cc.map, pid);
    if (!proc) {
      break;
    }
    if (proc->wstatus != -1) {
      break;
    }
    pthread_cond_wait(&cc.cond, &cc.mtx);
  }
  pthread_mutex_unlock(&cc.mtx);
  return 0;
}

iwrc iwn_proc_wait_list_timeout(const pid_t *pids_, int pids_num, long timeout_ms, bool *out_timeout) {
  if (!pids_ || pids_num < 1) {
    return 0;
  }
  if (pids_num > 4096) {
    return IW_ERROR_INVALID_ARGS;
  }
  if (out_timeout) {
    *out_timeout = false;
  }
  iwrc rc = 0;
  int pids_towait = 0;
  long remaining = timeout_ms;
  pid_t pids[pids_num];
  for (int i = 0; i < pids_num; ++i) {
    if (pids_[i] != -1) {
      pids_towait++;
      pids[i] = pids_[i];
    } else {
      pids[i] = -1;
    }
  }
  pthread_mutex_lock(&cc.mtx);
  while (pids_towait > 0) {
    for (int i = 0; i < pids_num; ++i) {
      if (pids[i] != -1) {
        struct proc *proc = cc.map ? iwhmap_get_u32(cc.map, pids[i]) : 0;
        if (!proc) {
          pids[i] = -1;
          --pids_towait;
        }
      }
    }
    if (pids_towait < 1) {
      break;
    }
    if (remaining > 0) {
      bool bv = false;
      uint64_t ts1, ts2;
      RCC(rc, finish, iwp_current_time_ms(&ts1, true));
      RCC(rc, finish, iw_cond_timed_wait_ms(&cc.cond, &cc.mtx, remaining, &bv));
      if (bv) {
        if (out_timeout) {
          *out_timeout = true;
        }
        break;
      }
      RCC(rc, finish, iwp_current_time_ms(&ts2, true));
      remaining -= (ts2 - ts1);
      if (remaining < 1) {
        if (out_timeout) {
          *out_timeout = true;
        }
        break;
      }
    } else {
      RCT(finish, pthread_cond_wait(&cc.cond, &cc.mtx));
    }
  }
finish:
  pthread_mutex_unlock(&cc.mtx);
  return rc;
}

iwrc iwn_proc_wait_timeout(pid_t pid, long timeout_ms, bool *out_timeout) {
  return iwn_proc_wait_list_timeout((pid_t[]) { pid }, 1, timeout_ms, out_timeout);
}

void iwn_proc_wait_all(void) {
  pthread_mutex_lock(&cc.mtx);
  do {
    if (!cc.map || iwhmap_count(cc.map) == 0) {
      break;
    }
    pthread_cond_wait(&cc.cond, &cc.mtx);
  } while (1);
  pthread_mutex_unlock(&cc.mtx);
}

iwrc iwn_proc_wait_all_timeout(long timeout_ms, bool *out_timeout) {
  iwrc rc = 0;
  if (out_timeout) {
    *out_timeout = false;
  }
  long remaining = timeout_ms;
  if (timeout_ms < 1) {
    iwn_proc_wait_all();
    return 0;
  }
  pthread_mutex_lock(&cc.mtx);
  do {
    bool bv = false;
    uint64_t ts1, ts2;
    if (!cc.map || iwhmap_count(cc.map) == 0) {
      break;
    }
    RCC(rc, finish, iwp_current_time_ms(&ts1, true));
    RCC(rc, finish, iw_cond_timed_wait_ms(&cc.cond, &cc.mtx, remaining, &bv));
    if (bv) {
      if (out_timeout) {
        *out_timeout = true;
      }
      break;
    }
    if (!cc.map || iwhmap_count(cc.map) == 0) {
      break;
    }
    RCC(rc, finish, iwp_current_time_ms(&ts2, true));
    remaining -= (ts2 - ts1);
    if (remaining < 1) {
      if (out_timeout) {
        *out_timeout = true;
      }
      break;
    }
  } while (1);
finish:
  pthread_mutex_unlock(&cc.mtx);
  return rc;
}

bool iwn_proc_set_user_data(pid_t pid, void *data) {
  pthread_mutex_lock(&cc.mtx);
  struct proc *proc = _proc_lookup_locked(pid);
  if (proc) {
    proc->user_data = data;
    pthread_mutex_unlock(&cc.mtx);
    return true;
  }
  pthread_mutex_unlock(&cc.mtx);
  return false;
}

void iwn_proc_ref(pid_t pid) {
  _proc_ref(pid);
}

void iwn_proc_unref(pid_t pid) {
  _proc_unref(pid);
}

static iwrc _write_channel(pid_t pid, const char *buf, size_t len, bool close, int kind) {
  iwrc rc = 0;
  pthread_mutex_lock(&cc.mtx);
  struct proc *proc = _proc_lookup_locked(pid);
  if (proc) {
    proc->refs++;
  }
  pthread_mutex_unlock(&cc.mtx);
  if (!proc) {
    return IW_ERROR_NOT_EXISTS;
  }
  pthread_mutex_lock(&proc->mtx);
  struct iwxstr **pbuf = kind == FDS_STDIN ? &proc->buf_stdin : &proc->buf_datain;
  if (proc->stopping || !proc->fds[kind] || (*pbuf && iwxstr_user_data_get(*pbuf))) {
    rc = IW_ERROR_INVALID_STATE;
    goto finish;
  }
  if (!*pbuf) {
    *pbuf = iwxstr_create_empty();
  }
  if (!*pbuf) {
    rc = iwrc_set_errno(IW_ERROR_ALLOC, errno);
    goto finish;
  }
  if (len > 0) {
    RCC(rc, finish, iwxstr_cat(*pbuf, buf, len));
  }
  if (close) {
    iwxstr_user_data_set(*pbuf, (void*) (intptr_t) 1, 0);
  }
  pthread_cond_broadcast(&proc->cond);
finish:
  pthread_mutex_unlock(&proc->mtx);
  _proc_unref(pid);
  return rc;
}

iwrc iwn_proc_stdin_write(pid_t pid, const void *buf, size_t len, bool close) {
  return _write_channel(pid, buf, len, close, FDS_STDIN);
}

iwrc iwn_proc_stdin_close(pid_t pid) {
  return iwn_proc_stdin_write(pid, "", 0, true);
}

iwrc iwn_proc_datain_write(pid_t pid, const char *buf, size_t len, bool close) {
  return _write_channel(pid, buf, len, close, FDS_DATAIN);
}

iwrc iwn_proc_datain_close(pid_t pid) {
  return iwn_proc_datain_write(pid, "", 0, true);
}

void iwn_proc_kill(pid_t pid, int signum) {
  pthread_mutex_lock(&cc.mtx);
  struct proc *proc = _proc_lookup_locked(pid);
  if (proc && signum) {
    proc->killed_signal = signum;
    if (proc->job) {
      TerminateJobObject(proc->job, (UINT) (signum & 0x7f));
    } else if (proc->process) {
      TerminateProcess(proc->process, (UINT) (signum & 0x7f));
    }
  }
  pthread_mutex_unlock(&cc.mtx);
}

void iwn_proc_kill_all(int signum) {
  pthread_mutex_lock(&cc.mtx);
  if (cc.map && signum) {
    struct iwhmap_iter it;
    iwhmap_iter_init(cc.map, &it);
    while (iwhmap_iter_next(&it)) {
      struct proc *proc = (struct proc*) it.val;
      if (proc && proc->refs > 0) {
        proc->killed_signal = signum;
        if (proc->job) {
          TerminateJobObject(proc->job, (UINT) (signum & 0x7f));
        } else if (proc->process) {
          TerminateProcess(proc->process, (UINT) (signum & 0x7f));
        }
      }
    }
  }
  pthread_mutex_unlock(&cc.mtx);
}

char* iwn_proc_command_get(const struct iwn_proc_spec *spec) {
  struct iwxstr *xstr = iwxstr_create_empty();
  if (!xstr) {
    return 0;
  }
  if (spec->path) {
    iwxstr_cat2(xstr, spec->path);
  }
  if (spec->args) {
    int i = 0;
    for (const char *arg = spec->args[0]; arg; arg = spec->args[++i]) {
      iwxstr_cat(xstr, " ", 1);
      iwxstr_cat2(xstr, arg);
    }
  }
  return iwxstr_destroy_keep_ptr(xstr);
}

bool iwn_proc_dispose2(int signal, long timeout_ms) {
  bool timeout = false;
  struct iwhmap *map = 0;
  iwn_proc_kill_all(signal ? signal : 9);
  iwrc rc = iwn_proc_wait_all_timeout(timeout_ms, &timeout);
  if (rc) {
    iwlog_ecode_error3(rc);
  }
  pthread_mutex_lock(&cc.mtx);
  if (cc.map && iwhmap_count(cc.map)) {
    // Outstanding readers and waiters still own references after a timeout.
    cc.disposing = true;
    struct iwhmap_iter it;
    iwhmap_iter_init(cc.map, &it);
    while (iwhmap_iter_next(&it)) {
      struct proc *proc = (struct proc*) it.val;
      if (proc->poller_keepalive_fd) {
        iwn_poller_remove(proc->spec.poller, proc->poller_keepalive_fd);
        proc->poller_keepalive_fd = 0;
      }
    }
  } else {
    map = cc.map;
    cc.map = 0;
  }
  pthread_cond_broadcast(&cc.cond);
  pthread_mutex_unlock(&cc.mtx);
  iwhmap_destroy(map);
  return timeout;
}

void iwn_proc_dispose(void) {
  iwn_proc_dispose2(0, 0);
}

int iwn_proc_num_managed(void) {
  int ret = 0;
  pthread_mutex_lock(&cc.mtx);
  if (cc.map) {
    ret = (int) iwhmap_count(cc.map);
  }
  pthread_mutex_unlock(&cc.mtx);
  return ret;
}
