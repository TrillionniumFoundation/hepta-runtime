#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
static int clean(unsigned long wanted) {
  struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
  struct __user_cap_data_struct d[2] = {{0}};
  if (syscall(SYS_capget, &h, d) != 0) return 0;
  if ((unsigned long)getuid() != wanted || geteuid() != getuid() || getgid() != getegid()) return 0;
  for (int i=0; i<2; i++)
    if (d[i].effective || d[i].permitted || d[i].inheritable) return 0;
  return 1;
}
int main(int argc, char **argv) {
  if (argc != 4) return 64;
  char *end = NULL;
  unsigned long wanted = strtoul(argv[3], &end, 10);
  if (!end || *end || !clean(wanted)) return 65;
  if (!strcmp(argv[1], "--child")) return 0;
  int protected_mode = !strcmp(argv[2], "protected");
  if (!protected_mode && strcmp(argv[2], "ordinary")) return 66;
  int source = open(argv[0], O_RDONLY|O_CLOEXEC);
  int image = memfd_create("protected-trace-control", MFD_CLOEXEC|MFD_ALLOW_SEALING);
  if (source < 0 || image < 0) return 67;
  struct stat before, after;
  if (fstat(source, &before) || !S_ISREG(before.st_mode)) return 68;
  char buffer[16384]; ssize_t size; off_t total = 0;
  while ((size = read(source, buffer, sizeof buffer)) > 0) {
    if (write(image, buffer, (size_t)size) != size) return 69;
    total += size;
  }
  if (size < 0 || total != before.st_size || fstat(source, &after)
      || after.st_dev != before.st_dev || after.st_ino != before.st_ino
      || after.st_size != before.st_size) return 70;
  if (close(source) || fchmod(image, 0500)
      || fcntl(image, F_ADD_SEALS, F_SEAL_WRITE|F_SEAL_GROW|F_SEAL_SHRINK|F_SEAL_SEAL)) return 71;
  int sealed = fcntl(image, F_DUPFD_CLOEXEC, 25);
  if (sealed < 25 || close(image)) return 72;
  pid_t child = fork();
  if (child == 0) {
    if (!clean(wanted)) _exit(73);
    if (protected_mode && (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)
                           || prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) != 0)) _exit(74);
    char *args[] = {"protected-trace-control-child", "--child", argv[2], argv[3], NULL};
    char *env[] = {NULL};
    syscall(SYS_execveat, sealed, "", args, env, AT_EMPTY_PATH);
    _exit(75);
  }
  int status = 0;
  if (child < 0 || waitpid(child, &status, 0) != child || status != 0 || !clean(wanted)) return 76;
  if (close(sealed)) return 77;
  char result[512];
  int n = snprintf(result, sizeof result,
    "{\"schema\":\"hia.protected-trace-control.v1\",\"parent_pid\":%ld,\"child_pid\":%ld,"
    "\"uid\":%lu,\"tracee_effective_permitted_inheritable_capabilities\":0,"
    "\"dumpability_disabled_before_exec\":%s,\"descriptor_only_empty_path_exec\":true,"
    "\"sealed_image\":true,\"before_and_after_exec_uid_caps_checked\":true}\n",
    (long)getpid(), (long)child, wanted, protected_mode ? "true" : "false");
  if (n <= 0 || n >= (int)sizeof result) return 78;
  int output = open(argv[1], O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC, 0600);
  if (output < 0 || write(output, result, (size_t)n) != n || close(output)) return 79;
  return write(STDOUT_FILENO, result, (size_t)n) == n ? 0 : 80;
}
