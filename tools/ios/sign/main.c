// Times native signing of the six post-quantum schemes on iOS. Arguments: the
// timed signatures per scheme and the output file, relative to the app's
// container, which must not exist yet. The file gets the JSON object of
// standard_sign. main() is the one of the benchmark apps
// (third_party/longfellow-zk/lib/testing/ios_app.m).
#include <fcntl.h>
#include <stddef.h>
#include <stdlib.h>
#include <unistd.h>

int standard_sign_ios(size_t reps);

int ProofsAppMain(int argc, char **argv) {
  if (argc != 3) return 1;
  char *end = NULL;
  const unsigned long reps = strtoul(argv[1], &end, 10);
  if (*argv[1] == '\0' || *end != '\0' || reps == 0) return 1;
  const int fd = open(argv[2], O_WRONLY | O_CREAT | O_EXCL, 0600);
  if (fd < 0 || dup2(fd, STDOUT_FILENO) < 0 || close(fd) != 0) return 1;
  return standard_sign_ios(reps);
}
