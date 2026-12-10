/* Copyright 2016 The ChromiumOS Authors
 * Use of this source code is governed by a BSD-style license that can be
 * found in the LICENSE file.
 *
 * Test platform independent logic of Minijail using gtest.
 */

#include <errno.h>

#include <dirent.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <gtest/gtest.h>

#include <functional>
#include <map>
#include <set>
#include <string>

#include "landlock_util.h"
#include "libminijail-private.h"
#include "libminijail.h"
#include "scoped_minijail.h"
#include "test_util.h"
#include "unittest_util.h"
#include "util.h"

namespace {

#if defined(__ANDROID__)
#define ROOT_PREFIX "/system"
#else
#define ROOT_PREFIX ""
#endif

constexpr char kShellPath[] = ROOT_PREFIX "/bin/sh";
constexpr char kCatPath[] = ROOT_PREFIX "/bin/cat";
constexpr char kPreloadPath[] = "./libminijailpreload.so";
constexpr size_t kBufferSize = 128;
constexpr bool kCompiledWithCoverage =
#if defined(CROS_CODE_COVERAGE_ENABLED)
    true;
#else
    false;
#endif

std::set<pid_t> GetProcessSubtreePids(pid_t root_pid) {
  std::set<pid_t> pids{root_pid};
  bool progress = false;

  do {
    progress = false;
    DIR* d = opendir("/proc");
    if (!d)
      pdie("opendir(\"/proc\")");

    struct dirent* dir_entry;
    while ((dir_entry = readdir(d)) != nullptr) {
      if (dir_entry->d_type != DT_DIR)
        continue;
      char* end;
      const int pid = strtol(dir_entry->d_name, &end, 10);
      if (*end != '\0')
        continue;
      std::string path = "/proc/" + std::to_string(pid) + "/stat";

      FILE* f = fopen(path.c_str(), "re");
      if (!f) {
        if (errno == ENOENT) {
          // This loop is inherently racy, since PIDs can be reaped in the
          // middle of this. Not being able to find one /proc/PID/stat file is
          // completely normal.
          continue;
        }
        pdie("fopen(%s)", path.c_str());
      }
      pid_t ppid;
      int ret = fscanf(f, "%*d (%*[^)]) %*c %d", &ppid);
      fclose(f);
      if (ret != 1) {
        continue;
      }
      if (pids.find(ppid) == pids.end())
        continue;
      progress |= pids.insert(pid).second;
    }
    closedir(d);
  } while (progress);
  return pids;
}

std::map<std::string, std::string> GetNamespaces(
    pid_t pid, const std::vector<std::string>& namespace_names) {
  std::map<std::string, std::string> namespaces;
  char buf[kBufferSize];
  for (const auto& namespace_name : namespace_names) {
    std::string path = "/proc/" + std::to_string(pid) + "/ns/" + namespace_name;
    ssize_t len = readlink(path.c_str(), buf, sizeof(buf));
    if (len == -1)
      pdie("readlink(\"%s\")", path.c_str());
    namespaces.emplace(namespace_name, std::string(buf, len));
  }
  return namespaces;
}

void set_preload_path(minijail* j) {
  // We need to get the absolute path because entering a new mntns will
  // implicitly chdir(/) for us.
  char* preload_path = realpath(kPreloadPath, nullptr);
  ASSERT_NE(preload_path, nullptr);
  minijail_set_preload_path(j, preload_path);
  free(preload_path);
}

}  // namespace

/* Silence unused variable warnings. */
TEST(silence, silence_unused) {
  EXPECT_STREQ(kLdPreloadEnvVar, kLdPreloadEnvVar);
  EXPECT_STREQ(kFdEnvVar, kFdEnvVar);
  EXPECT_STRNE(kFdEnvVar, kLdPreloadEnvVar);
}

TEST(consumebytes, zero) {
  char buf[1024];
  size_t len = sizeof(buf);
  char* pos = &buf[0];
  EXPECT_NE(nullptr, consumebytes(0, &pos, &len));
  EXPECT_EQ(&buf[0], pos);
  EXPECT_EQ(sizeof(buf), len);
}

TEST(consumebytes, exact) {
  char buf[1024];
  size_t len = sizeof(buf);
  char* pos = &buf[0];
  /* One past the end since it consumes the whole buffer. */
  char* end = &buf[sizeof(buf)];
  EXPECT_NE(nullptr, consumebytes(len, &pos, &len));
  EXPECT_EQ((size_t)0, len);
  EXPECT_EQ(end, pos);
}

TEST(consumebytes, half) {
  char buf[1024];
  size_t len = sizeof(buf);
  char* pos = &buf[0];
  /* One past the end since it consumes the whole buffer. */
  char* end = &buf[sizeof(buf) / 2];
  EXPECT_NE(nullptr, consumebytes(len / 2, &pos, &len));
  EXPECT_EQ(sizeof(buf) / 2, len);
  EXPECT_EQ(end, pos);
}

TEST(consumebytes, toolong) {
  char buf[1024];
  size_t len = sizeof(buf);
  char* pos = &buf[0];
  /* One past the end since it consumes the whole buffer. */
  EXPECT_EQ(nullptr, consumebytes(len + 1, &pos, &len));
  EXPECT_EQ(sizeof(buf), len);
  EXPECT_EQ(&buf[0], pos);
}

TEST(consumestr, zero) {
  char buf[1024];
  size_t len = 0;
  char* pos = &buf[0];
  memset(buf, 0xff, sizeof(buf));
  EXPECT_EQ(nullptr, consumestr(&pos, &len));
  EXPECT_EQ((size_t)0, len);
  EXPECT_EQ(&buf[0], pos);
}

TEST(consumestr, nonul) {
  char buf[1024];
  size_t len = sizeof(buf);
  char* pos = &buf[0];
  memset(buf, 0xff, sizeof(buf));
  EXPECT_EQ(nullptr, consumestr(&pos, &len));
  EXPECT_EQ(sizeof(buf), len);
  EXPECT_EQ(&buf[0], pos);
}

TEST(consumestr, full) {
  char buf[1024];
  size_t len = sizeof(buf);
  char* pos = &buf[0];
  memset(buf, 0xff, sizeof(buf));
  buf[sizeof(buf) - 1] = '\0';
  EXPECT_EQ((void*)buf, consumestr(&pos, &len));
  EXPECT_EQ((size_t)0, len);
  EXPECT_EQ(&buf[sizeof(buf)], pos);
}

TEST(consumestr, trailing_nul) {
  char buf[1024];
  size_t len = sizeof(buf) - 1;
  char* pos = &buf[0];
  memset(buf, 0xff, sizeof(buf));
  buf[sizeof(buf) - 1] = '\0';
  EXPECT_EQ(nullptr, consumestr(&pos, &len));
  EXPECT_EQ(sizeof(buf) - 1, len);
  EXPECT_EQ(&buf[0], pos);
}

class MarshalTest : public ::testing::Test {
 protected:
  virtual void SetUp() {
    m_ = minijail_new();
    j_ = minijail_new();
    size_ = minijail_size(m_);
  }
  virtual void TearDown() {
    minijail_destroy(m_);
    minijail_destroy(j_);
  }

  char buf_[4096];
  struct minijail* m_;
  struct minijail* j_;
  size_t size_;
};

TEST_F(MarshalTest, empty) {
  ASSERT_EQ(0, minijail_marshal(m_, buf_, sizeof(buf_)));
  EXPECT_EQ(0, minijail_unmarshal(j_, buf_, size_));
}

TEST_F(MarshalTest, 0xff) {
  memset(buf_, 0xff, sizeof(buf_));
  /* Should fail on the first consumestr since a NUL will never be found. */
  EXPECT_EQ(-EINVAL, minijail_unmarshal(j_, buf_, sizeof(buf_)));
}

TEST_F(MarshalTest, copy_empty) {
  ASSERT_EQ(0, minijail_copy_jail(m_, j_));
}

TEST_F(MarshalTest, profile_flags) {
  minijail_bind(m_, "/var", "/var", false);
  minijail_set_using_minimalistic_mountns(m_);
  minijail_set_enable_profile_fs_restrictions(m_);
  minijail_add_minimalistic_mountns_fs_rules(m_);
  size_ = minijail_size(m_);
  for (size_t offset = 0; offset < 8; ++offset) {
    do_log(LOG_INFO, "offset: %zu", offset);
    ASSERT_EQ(0, minijail_marshal(m_, buf_ + offset, sizeof(buf_) - offset));
    EXPECT_EQ(0, minijail_unmarshal(j_, buf_ + offset, size_));
  }
}

TEST_F(MarshalTest, truncated) {
  ASSERT_EQ(0, minijail_bind(m_, "/var", "/var", false));
  ASSERT_EQ(0, minijail_bind(m_, "/tmp", "/tmp", false));
  ASSERT_EQ(0, minijail_add_to_cgroup(m_, "/sys/fs/cgroup/test/tasks"));
  ASSERT_EQ(1, minijail_add_fs_restriction_ro(m_, "/var"));
  ASSERT_EQ(1, minijail_add_fs_restriction_ro(m_, "/tmp"));
  size_ = minijail_size(m_);
  ASSERT_LE(size_, sizeof(buf_));
  ASSERT_EQ(0, minijail_marshal(m_, buf_, sizeof(buf_)));
  for (size_t len = 0; len < size_; ++len) {
    const ScopedMinijail j(minijail_new());
    EXPECT_EQ(-EINVAL, minijail_unmarshal(j.get(), buf_, len)) << "len=" << len;
  }
  EXPECT_EQ(0, minijail_unmarshal(j_, buf_, size_));
}

TEST_F(MarshalTest, zero_fs_rules_fd) {
  ASSERT_EQ(0, minijail_marshal(m_, buf_, sizeof(buf_)));
  ASSERT_GE(size_, sizeof(int));
  memset(buf_ + size_ - sizeof(int), 0, sizeof(int));
  EXPECT_EQ(0, minijail_unmarshal(j_, buf_, size_));
}

namespace {

size_t FindUniqueCountOffset(const char* b0, const char* b1, const char* b2,
                             size_t len) {
  size_t found_offset = len;
  size_t matches = 0;
  for (size_t off = 0; off + sizeof(size_t) <= len; off += sizeof(size_t)) {
    size_t v0, v1, v2;
    memcpy(&v0, b0 + off, sizeof(size_t));
    memcpy(&v1, b1 + off, sizeof(size_t));
    memcpy(&v2, b2 + off, sizeof(size_t));
    if (v0 == 0 && v1 == 1 && v2 == 2) {
      found_offset = off;
      ++matches;
    }
  }
  EXPECT_EQ(1U, matches);
  return found_offset;
}

int CountOpenFds() {
  DIR* dir = opendir("/proc/self/fd");
  if (!dir)
    return -1;
  int count = 0;
  while (readdir(dir) != nullptr)
    ++count;
  closedir(dir);
  return count;
}

}  // namespace

TEST_F(MarshalTest, rlimit_count_bounds) {
  char b1[sizeof(buf_)];
  char b2[sizeof(buf_)];
  ASSERT_EQ(0, minijail_marshal(m_, buf_, sizeof(buf_)));
  ASSERT_EQ(0, minijail_rlimit(m_, RLIMIT_NOFILE, 1024, 1024));
  ASSERT_EQ(size_, minijail_size(m_));
  ASSERT_EQ(0, minijail_marshal(m_, b1, sizeof(b1)));
  ASSERT_EQ(0, minijail_rlimit(m_, RLIMIT_CPU, 60, 60));
  ASSERT_EQ(size_, minijail_size(m_));
  ASSERT_EQ(0, minijail_marshal(m_, b2, sizeof(b2)));

  size_t off = FindUniqueCountOffset(buf_, b1, b2, size_);
  ASSERT_LT(off, size_);

  const size_t max_rlimits = 32;
  memcpy(buf_ + off, &max_rlimits, sizeof(max_rlimits));
  const ScopedMinijail ok_jail(minijail_new());
  EXPECT_EQ(0, minijail_unmarshal(ok_jail.get(), buf_, size_));

  const size_t too_many = max_rlimits + 1;
  memcpy(buf_ + off, &too_many, sizeof(too_many));
  EXPECT_EQ(-EINVAL, minijail_unmarshal(j_, buf_, size_));
}

TEST_F(MarshalTest, preserved_fd_count_bounds) {
  char b1[sizeof(buf_)];
  char b2[sizeof(buf_)];
  ASSERT_EQ(0, minijail_marshal(m_, buf_, sizeof(buf_)));
  ASSERT_EQ(0, minijail_preserve_fd(m_, 0, 0));
  ASSERT_EQ(size_, minijail_size(m_));
  ASSERT_EQ(0, minijail_marshal(m_, b1, sizeof(b1)));
  ASSERT_EQ(0, minijail_preserve_fd(m_, 1, 1));
  ASSERT_EQ(size_, minijail_size(m_));
  ASSERT_EQ(0, minijail_marshal(m_, b2, sizeof(b2)));

  size_t off = FindUniqueCountOffset(buf_, b1, b2, size_);
  ASSERT_LT(off, size_);

  const size_t max_preserved_fds = 256;
  memcpy(buf_ + off, &max_preserved_fds, sizeof(max_preserved_fds));
  const ScopedMinijail ok_jail(minijail_new());
  EXPECT_EQ(0, minijail_unmarshal(ok_jail.get(), buf_, size_));

  const size_t too_many = max_preserved_fds + 1;
  memcpy(buf_ + off, &too_many, sizeof(too_many));
  EXPECT_EQ(-EINVAL, minijail_unmarshal(j_, buf_, size_));
}

TEST_F(MarshalTest, fs_rules_does_not_leak_fd) {
  if (!minijail_is_fs_restriction_available())
    GTEST_SKIP();
  ASSERT_EQ(1, minijail_add_fs_restriction_ro(m_, "/var"));
  size_ = minijail_size(m_);
  ASSERT_LE(size_, sizeof(buf_));
  ASSERT_EQ(0, minijail_marshal(m_, buf_, sizeof(buf_)));

  int fds_before = CountOpenFds();
  ASSERT_GT(fds_before, 0);
  ASSERT_EQ(0, minijail_unmarshal(j_, buf_, size_));
  EXPECT_EQ(fds_before, CountOpenFds());
}

TEST(KillTest, running_process) {
  const ScopedMinijail j(minijail_new());
  char* const argv[] = {"sh", "-c", "sleep 1000", nullptr};
  EXPECT_EQ(minijail_run(j.get(), kShellPath, argv), 0);
  EXPECT_EQ(minijail_kill(j.get()), 128 + SIGTERM);
  EXPECT_EQ(minijail_kill(j.get()), -ESRCH);
}

TEST(KillTest, process_already_awaited) {
  const ScopedMinijail j(minijail_new());
  char* const argv[] = {"sh", "-c", "sleep 1; exit 42", nullptr};
  set_preload_path(j.get());
  EXPECT_EQ(minijail_run(j.get(), kShellPath, argv), 0);
  EXPECT_EQ(minijail_wait(j.get()), 42);
  EXPECT_EQ(minijail_kill(j.get()), -ESRCH);
}

TEST(KillTest, process_already_finished_but_not_awaited) {
  int fds[2];
  const ScopedMinijail j(minijail_new());
  char* const argv[] = {"sh", "-c", "exit 42", nullptr};
  set_preload_path(j.get());
  ASSERT_EQ(pipe(fds), 0);
  EXPECT_EQ(minijail_run(j.get(), kShellPath, argv), 0);
  ASSERT_EQ(close(fds[1]), 0);
  // Wait for process to finish.
  char buf[PIPE_BUF];
  EXPECT_EQ(read(fds[0], buf, PIPE_BUF), 0);
  EXPECT_EQ(minijail_kill(j.get()), 42);
  EXPECT_EQ(minijail_wait(j.get()), -ECHILD);
}

TEST(KillTest, process_not_started) {
  const ScopedMinijail j(minijail_new());
  EXPECT_EQ(minijail_kill(j.get()), -ECHILD);
}

TEST(WaitTest, return_zero) {
  const ScopedMinijail j(minijail_new());
  char* const argv[] = {"sh", "-c", "exit 0", nullptr};
  set_preload_path(j.get());
  EXPECT_EQ(minijail_run(j.get(), kShellPath, argv), 0);
  EXPECT_EQ(minijail_wait(j.get()), 0);
}

TEST(WaitTest, return_max) {
  const ScopedMinijail j(minijail_new());
  char* const argv[] = {"sh", "-c", "exit 255", nullptr};
  set_preload_path(j.get());
  EXPECT_EQ(minijail_run(j.get(), kShellPath, argv), 0);
  EXPECT_EQ(minijail_wait(j.get()), 255);
}

TEST(WaitTest, return_modulo) {
  const ScopedMinijail j(minijail_new());
  char* const argv[] = {"sh", "-c", "exit 256", nullptr};
  set_preload_path(j.get());
  EXPECT_EQ(minijail_run(j.get(), kShellPath, argv), 0);
  EXPECT_EQ(minijail_wait(j.get()), 0);
}

TEST(WaitTest, killed_by_sigkill) {
  const ScopedMinijail j(minijail_new());
  char* const argv[] = {"sh", "-c", "kill -KILL $$; sleep 1000", nullptr};
  set_preload_path(j.get());
  EXPECT_EQ(minijail_run(j.get(), kShellPath, argv), 0);
  EXPECT_EQ(minijail_wait(j.get()), MINIJAIL_ERR_SIG_BASE + SIGKILL);
}

TEST(WaitTest, killed_by_sigsys) {
  const ScopedMinijail j(minijail_new());
  char* const argv[] = {"sh", "-c", "kill -SYS $$; sleep 1000", nullptr};
  set_preload_path(j.get());
  EXPECT_EQ(minijail_run(j.get(), kShellPath, argv), 0);
  EXPECT_EQ(minijail_wait(j.get()), MINIJAIL_ERR_SECCOMP_VIOLATION);
}

TEST(WaitTest, command_not_found) {
  const ScopedMinijail j(minijail_new());
  char* const argv[] = {"whatever", nullptr};
  EXPECT_EQ(minijail_run(j.get(), "command that cannot be found", argv), 0);
  EXPECT_EQ(minijail_wait(j.get()), MINIJAIL_ERR_NO_COMMAND);
}

TEST(WaitTest, command_not_run) {
  const ScopedMinijail j(minijail_new());
  char* const argv[] = {"whatever", nullptr};
  EXPECT_EQ(minijail_run(j.get(), "/dev/null", argv), 0);
  EXPECT_EQ(minijail_wait(j.get()), MINIJAIL_ERR_NO_ACCESS);
}

TEST(WaitTest, no_process) {
  const ScopedMinijail j(minijail_new());
  EXPECT_EQ(minijail_wait(j.get()), -ECHILD);
}

TEST(WaitTest, can_wait_only_once) {
  const ScopedMinijail j(minijail_new());
  char* const argv[] = {"sh", "-c", "exit 0", nullptr};
  set_preload_path(j.get());
  EXPECT_EQ(minijail_run(j.get(), kShellPath, argv), 0);
  EXPECT_EQ(minijail_wait(j.get()), 0);
  EXPECT_EQ(minijail_wait(j.get()), -ECHILD);
}

TEST(Test, seccomp_logging_emits_warning_to_stderr_when_logging_to_fd) {
  if (!debug_logging_allowed())
    GTEST_SKIP() << "seccomp logging disabled in this build";

  std::string policy_path = source_path("test/seccomp.policy");

  int pipefd[2];
  ASSERT_EQ(pipe(pipefd), 0);

  pid_t pid = fork();
  ASSERT_GE(pid, 0);

  if (pid == 0) {
    close(pipefd[0]);
    minijail_log_to_fd(pipefd[1], LOG_INFO);

    ScopedMinijail j(minijail_new());
    minijail_no_new_privs(j.get());
    minijail_use_seccomp_filter(j.get());
    minijail_log_seccomp_filter_failures(j.get());
    minijail_parse_seccomp_filters(j.get(), policy_path.c_str());

    minijail_enter(j.get());
    _exit(0);
  }

  close(pipefd[1]);

  std::string log_output;
  char buffer[256];
  ssize_t read_ret;
  while ((read_ret = read(pipefd[0], buffer, sizeof(buffer))) > 0) {
    log_output.append(buffer, static_cast<size_t>(read_ret));
  }
  close(pipefd[0]);

  int status;
  ASSERT_EQ(waitpid(pid, &status, 0), pid);
  ASSERT_TRUE(WIFEXITED(status));
  EXPECT_EQ(WEXITSTATUS(status), 0);

  EXPECT_NE(log_output.find("logging seccomp filter failures"),
            std::string::npos);
}

TEST(Test, minijail_preserve_fd_no_leak) {
  const ScopedMinijail j(minijail_new());
  char* const script = R"(
      echo Hi >&1;
      exec 1>&-;
      read line1;
      read line2;
      echo "$line1$line2 and Goodbye" >&2;
      exit 42;
    )";
  char* const argv[] = {"sh", "-c", script, nullptr};

  struct rlimit limit {};
  ASSERT_EQ(0, getrlimit(RLIMIT_NOFILE, &limit));
  const int high_fd = static_cast<int>(limit.rlim_cur) - 1;

  const int npipes = 4;
  int fds[npipes][2];

  // Create pipes.
  for (int i = 0; i < npipes; ++i) {
    ASSERT_EQ(pipe(fds[i]), 0);
  }

  // (b/308042314) Move a pipe to > 1024 to check for a crash.
  ASSERT_FALSE(minijail_fd_is_open(high_fd)) << "high_fd is already in use";
  ASSERT_EQ(dup2(fds[3][1], high_fd), high_fd) << strerror(errno);
  EXPECT_EQ(close(fds[3][1]), 0);
  fds[3][1] = high_fd;

  // All pipes are output pipes except for the first one which is used as
  // input pipe.
  std::swap(fds[0][0], fds[0][1]);

  for (int i = 0; i < npipes; ++i) {
    const int fd = fds[i][1];
    minijail_preserve_fd(j.get(), fd, i);
  }

  minijail_close_open_fds(j.get());

  EXPECT_EQ(minijail_run_no_preload(j.get(), kShellPath, argv), 0);

  // Close unused end of pipes.
  for (int i = 0; i < npipes; ++i) {
    const int fd = fds[i][1];
    ASSERT_EQ(close(fd), 0);
  }

  const int in = fds[0][0];
  const int out = fds[1][0];
  const int err = fds[2][0];

  char buf[PIPE_BUF];
  ssize_t nbytes;

  // Check that stdout pipe works.
  nbytes = read(out, buf, PIPE_BUF);
  ASSERT_GT(nbytes, 0);
  EXPECT_EQ(std::string(buf, nbytes), "Hi\n");

  // Check that the write end of stdout pipe got closed by the child process. If
  // the child process kept other file descriptors connected to stdout, then the
  // parent process wouldn't be able to detect that all write ends of this pipe
  // are closed and it would block here.
  EXPECT_EQ(read(out, buf, PIPE_BUF), 0);
  ASSERT_EQ(close(out), 0);

  // Check that stdin pipe works.
  const std::string s = "Greetings\n";
  EXPECT_EQ(write(in, s.data(), s.size()), s.size());

  // Close write end of pipe connected to child's stdin. If there was another
  // file descriptor connected to this write end, then the child process
  // wouldn't be able to detect that this write end is closed and it would
  // block.
  ASSERT_EQ(close(in), 0);

  // Check that child process continued and ended.
  nbytes = read(err, buf, PIPE_BUF);
  ASSERT_GT(nbytes, 0);
  EXPECT_EQ(std::string(buf, nbytes), "Greetings and Goodbye\n");

  // Check that the write end of the stderr pipe is closed when the child
  // process finishes.
  EXPECT_EQ(read(err, buf, PIPE_BUF), 0);
  ASSERT_EQ(close(err), 0);

  // Check the child process termination status.
  EXPECT_EQ(minijail_wait(j.get()), 42);
}

TEST(Test, close_original_pipes_after_dup2) {
  // Pipe used by child process to signal that it continued after reading from
  // stdin.
  int to_wait[2];
  ASSERT_EQ(pipe(to_wait), 0);

  const ScopedMinijail j(minijail_new());
  // Ensure the child inherits a stable write fd for signaling.
  const int preserved_fd = 3;
  minijail_preserve_fd(j.get(), to_wait[1], preserved_fd);

  char* program;
  ASSERT_GT(asprintf(&program, R"(
      echo Hi >&1;
      echo There >&2;
      exec 1>&-;
      exec 2>&-;
      echo ready >&%d;         # Signal parent that we closed fd 1 and 2
      read line1;
      read line2;
      echo "$line1$line2 and Goodbye" >&%d;
      exit 42;
    )",
                     preserved_fd, preserved_fd),
            0);
  char* const argv[] = {"sh", "-c", program, nullptr};

  pid_t child_pid = -1;
  int in = -1;
  int out = -1;
  int err = -1;
  EXPECT_EQ(minijail_run_pid_pipes_no_preload(j.get(), kShellPath, argv,
                                               &child_pid, &in, &out, &err),
            0);
  free(program);

  // Close parent's copy of child's write end of signaling pipe.
  ASSERT_EQ(close(to_wait[1]), 0);

  EXPECT_GT(child_pid, 0);
  EXPECT_GT(in, 0);
  EXPECT_GT(out, 0);
  EXPECT_GT(err, 0);

  struct stat st;
  ASSERT_EQ(fstat(err, &st), 0);
  ino_t pipe_inode = st.st_ino;

  char buf[PIPE_BUF];
  ssize_t n;

  // Check that stdout and stderr pipes work.
  n = read(out, buf, PIPE_BUF);
  ASSERT_GT(n, 0);
  EXPECT_EQ(std::string(buf, n), "Hi\n");

  n = read(err, buf, PIPE_BUF);
  ASSERT_GT(n, 0);
  EXPECT_EQ(std::string(buf, n), "There\n");

  // Check that the write end of stdout pipe got closed by the child.
  EXPECT_EQ(read(out, buf, PIPE_BUF), 0);
  ASSERT_EQ(close(out), 0);

  // Read "ready" signal from child.
  n = read(to_wait[0], buf, PIPE_BUF);
  ASSERT_GT(n, 0);
  EXPECT_EQ(std::string(buf, n), "ready\n");

  // Now verify that fd 2 is closed in the child via /proc.
  // Note: we do not check read(err) == 0 here because mksh keeps the pipe
  // open on a high fd internally.
  auto is_fd_open_in_child = [](pid_t pid, int fd, ino_t inode) -> bool {
    char path[PATH_MAX];
    snprintf(path, sizeof(path), "/proc/%d/fd/%d", pid, fd);
    char link_target[PATH_MAX];
    ssize_t len = readlink(path, link_target, sizeof(link_target) - 1);
    if (len <= 0) {
      return false;
    }
    link_target[len] = '\0';
    char expected_target[64];
    snprintf(expected_target, sizeof(expected_target),
             "pipe:[%lu]", (unsigned long)inode);
    return strcmp(link_target, expected_target) == 0;
  };
  EXPECT_FALSE(is_fd_open_in_child(child_pid, 2, pipe_inode));
  ASSERT_EQ(close(err), 0);

  // Check that stdin pipe works.
  const std::string s = "Greetings\n";
  EXPECT_EQ(write(in, s.data(), s.size()), s.size());

  // Close write end of pipe connected to child's stdin. If there was another
  // file descriptor connected to this write end, then the child wouldn't be
  // able to detect that this write end is closed and it would block.
  ASSERT_EQ(close(in), 0);

  // Check that child process continued and ended.
  n = read(to_wait[0], buf, PIPE_BUF);
  ASSERT_GT(n, 0);
  EXPECT_EQ(std::string(buf, n), "Greetings and Goodbye\n");
  ASSERT_EQ(close(to_wait[0]), 0);

  EXPECT_EQ(minijail_wait(j.get()), 42);
}

TEST(Test, minijail_no_clobber_pipe_fd) {
  const ScopedMinijail j(minijail_new());
  char* const script = R"(
      echo Hi >&1;
      exec 1>&-;
      exec 4>&-;
      exec 7>&-;
      read line1;
      read line2;
      echo "$line1$line2 and Goodbye" >&2;
      exit 42;
    )";
  char* const argv[] = {"sh", "-c", script, nullptr};

  const int npipes = 3;
  int fds[npipes][2];

  // Create pipes.
  for (int i = 0; i < npipes; ++i) {
    ASSERT_EQ(pipe(fds[i]), 0);
  }

  // All pipes are output pipes except for the first one which is used as
  // input pipe.
  std::swap(fds[0][0], fds[0][1]);

  // Generate a lot of mappings to try to clobber any file descriptors generated
  // by libminijail.
  for (int offset = 0; offset < npipes * 3; offset += npipes) {
    for (int i = 0; i < npipes; ++i) {
      const int fd = fds[i][1];
      minijail_preserve_fd(j.get(), fd, i + offset);
    }
  }

  minijail_close_open_fds(j.get());

  EXPECT_EQ(minijail_run_no_preload(j.get(), kShellPath, argv), 0);

  // Close unused end of pipes.
  for (int i = 0; i < npipes; ++i) {
    const int fd = fds[i][1];
    ASSERT_EQ(close(fd), 0);
  }

  const int in = fds[0][0];
  const int out = fds[1][0];
  const int err = fds[2][0];

  char buf[PIPE_BUF];
  ssize_t nbytes;

  // Check that stdout pipe works.
  nbytes = read(out, buf, PIPE_BUF);
  ASSERT_GT(nbytes, 0);
  EXPECT_EQ(std::string(buf, nbytes), "Hi\n");

  // Check that the write end of stdout pipe got closed by the child process. If
  // the child process kept other file descriptors connected to stdout, then the
  // parent process wouldn't be able to detect that all write ends of this pipe
  // are closed and it would block here.
  EXPECT_EQ(read(out, buf, PIPE_BUF), 0);
  ASSERT_EQ(close(out), 0);

  // Check that stdin pipe works.
  const std::string s = "Greetings\n";
  EXPECT_EQ(write(in, s.data(), s.size()), s.size());

  // Close write end of pipe connected to child's stdin. If there was another
  // file descriptor connected to this write end, then the child process
  // wouldn't be able to detect that this write end is closed and it would
  // block.
  ASSERT_EQ(close(in), 0);

  // Check that child process continued and ended.
  nbytes = read(err, buf, PIPE_BUF);
  ASSERT_GT(nbytes, 0);
  EXPECT_EQ(std::string(buf, nbytes), "Greetings and Goodbye\n");

  // Check that the write end of the stderr pipe is closed when the child
  // process finishes.
  EXPECT_EQ(read(err, buf, PIPE_BUF), 0);
  ASSERT_EQ(close(err), 0);

  // Check the child process termination status.
  EXPECT_EQ(minijail_wait(j.get()), 42);
}

TEST(Test, minijail_run_env_pid_pipes_no_preload) {
  ScopedMinijail j(minijail_new());

  char* argv[4];
  argv[0] = const_cast<char*>(kShellPath);
  argv[1] = "-c";
  argv[2] = "echo \"${TEST_PARENT+set}|${TEST_VAR}\"";
  argv[3] = nullptr;

  char* envp[2];
  envp[0] = "TEST_VAR=test";
  envp[1] = nullptr;

  // Set a canary env var in the parent that should not be present in the child.
  ASSERT_EQ(setenv("TEST_PARENT", "test", 1 /*overwrite*/), 0);

  pid_t pid;
  int child_stdin, child_stdout, child_stderr;
  int mj_run_ret = minijail_run_env_pid_pipes_no_preload(
      j.get(), argv[0], argv, envp, &pid, &child_stdin, &child_stdout,
      &child_stderr);
  ASSERT_EQ(mj_run_ret, 0);
  ASSERT_EQ(close(child_stdin), 0);
  ASSERT_EQ(close(child_stderr), 0);

  char buf[kBufferSize] = {};
  ssize_t read_ret = read(child_stdout, buf, sizeof(buf) - 1);
  ASSERT_GT(read_ret, 0);
  EXPECT_STREQ(buf, "|test\n");
  ASSERT_EQ(close(child_stdout), 0);

  int status;
  EXPECT_EQ(waitpid(pid, &status, 0), pid);
  ASSERT_TRUE(WIFEXITED(status));
  EXPECT_EQ(WEXITSTATUS(status), 0);

  // An empty environment should clear the parent's environment as well.
  char* empty_envp[1] = {nullptr};
  mj_run_ret = minijail_run_env_pid_pipes_no_preload(
      j.get(), argv[0], argv, empty_envp, &pid, &child_stdin, &child_stdout,
      &child_stderr);
  ASSERT_EQ(mj_run_ret, 0);
  ASSERT_EQ(close(child_stdin), 0);
  ASSERT_EQ(close(child_stderr), 0);

  memset(buf, 0, sizeof(buf));
  read_ret = read(child_stdout, buf, sizeof(buf) - 1);
  ASSERT_GT(read_ret, 0);
  EXPECT_STREQ(buf, "|\n");
  ASSERT_EQ(close(child_stdout), 0);

  EXPECT_EQ(waitpid(pid, &status, 0), pid);
  ASSERT_TRUE(WIFEXITED(status));
  EXPECT_EQ(WEXITSTATUS(status), 0);

  ASSERT_EQ(unsetenv("TEST_PARENT"), 0);
}

TEST(Test, minijail_run_env_pid_pipes) {
  // TODO(crbug.com/895875): The preload library interferes with ASan since they
  // both need to use LD_PRELOAD.
  // TODO(b/238743201): This test consistently breaks with code coverage
  // enabled. That should be fixed.
  if (kCompiledWithCoverage || running_with_asan())
    GTEST_SKIP();

  ScopedMinijail j(minijail_new());
  set_preload_path(j.get());

  char* argv[4];
  argv[0] = const_cast<char*>(kCatPath);
  argv[1] = NULL;

  pid_t pid;
  int child_stdin, child_stdout;
  int mj_run_ret = minijail_run_pid_pipes(j.get(), argv[0], argv, &pid,
                                          &child_stdin, &child_stdout, NULL);
  EXPECT_EQ(mj_run_ret, 0);

  char teststr[] = "test\n";
  const size_t teststr_len = strlen(teststr);
  ssize_t write_ret = write(child_stdin, teststr, teststr_len);
  EXPECT_EQ(write_ret, static_cast<ssize_t>(teststr_len));

  char buf[kBufferSize] = {};
  ssize_t read_ret = read(child_stdout, buf, sizeof(buf) - 1);
  EXPECT_EQ(read_ret, static_cast<ssize_t>(teststr_len));
  EXPECT_STREQ(buf, teststr);

  int status;
  EXPECT_EQ(kill(pid, SIGTERM), 0);
  EXPECT_EQ(waitpid(pid, &status, 0), pid);
  ASSERT_TRUE(WIFSIGNALED(status));
  EXPECT_EQ(WTERMSIG(status), SIGTERM);

  argv[0] = const_cast<char*>(kShellPath);
  argv[1] = "-c";
  argv[2] = "echo \"${TEST_PARENT+set}|${TEST_VAR}\" >&2";
  argv[3] = nullptr;

  char* envp[2];
  envp[0] = "TEST_VAR=test";
  envp[1] = NULL;

  // Set a canary env var in the parent that should not be present in the child.
  ASSERT_EQ(setenv("TEST_PARENT", "test", 1 /*overwrite*/), 0);

  int child_stderr;
  mj_run_ret =
      minijail_run_env_pid_pipes(j.get(), argv[0], argv, envp, &pid,
                                 &child_stdin, &child_stdout, &child_stderr);
  EXPECT_EQ(mj_run_ret, 0);

  memset(buf, 0, sizeof(buf));
  read_ret = read(child_stderr, buf, sizeof(buf) - 1);
  EXPECT_GE(read_ret, 0);
  EXPECT_STREQ(buf, "|test\n");

  EXPECT_EQ(waitpid(pid, &status, 0), pid);
  ASSERT_TRUE(WIFEXITED(status));
  EXPECT_EQ(WEXITSTATUS(status), 0);
}

TEST(Test, minijail_run_fd_env_pid_pipes) {
  // TODO(crbug.com/895875): The preload library interferes with ASan since they
  // both need to use LD_PRELOAD.
  // TODO(b/238743201): This test consistently breaks with code coverage
  // enabled. That should be fixed.
  if (kCompiledWithCoverage || running_with_asan())
    GTEST_SKIP();

  ScopedMinijail j(minijail_new());
  set_preload_path(j.get());

  char* argv[4];
  argv[0] = const_cast<char*>(kShellPath);
  argv[1] = "-c";
  argv[2] = "echo \"${TEST_PARENT+set}|${TEST_VAR}\" >&2\n";
  argv[3] = nullptr;

  char* envp[2];
  envp[0] = "TEST_VAR=test";
  envp[1] = nullptr;

  // Set a canary env var in the parent that should not be present in the child.
  ASSERT_EQ(setenv("TEST_PARENT", "test", 1 /*overwrite*/), 0);

  int elf_fd = open(const_cast<char*>(kShellPath), O_RDONLY | O_CLOEXEC);
  ASSERT_NE(elf_fd, -1);

  int dev_null = open("/dev/null", O_RDONLY);
  ASSERT_NE(dev_null, -1);
  // Create a mapping to dev_null that would clobber elf_fd if it is not
  // relocated.
  minijail_preserve_fd(j.get(), dev_null, elf_fd);

  pid_t pid;
  int child_stdin, child_stdout, child_stderr;
  int mj_run_ret =
      minijail_run_fd_env_pid_pipes(j.get(), elf_fd, argv, envp, &pid,
                                    &child_stdin, &child_stdout, &child_stderr);
  EXPECT_EQ(mj_run_ret, 0);
  close(dev_null);

  char buf[kBufferSize] = {};
  ssize_t read_ret = read(child_stderr, buf, sizeof(buf) - 1);
  EXPECT_GE(read_ret, 0);
  EXPECT_STREQ(buf, "|test\n");

  int status;
  EXPECT_EQ(waitpid(pid, &status, 0), pid);
  ASSERT_TRUE(WIFEXITED(status));
  EXPECT_EQ(WEXITSTATUS(status), 0);
}

TEST(Test, minijail_run_env_pid_pipes_with_local_preload) {
  // TODO(crbug.com/895875): The preload library interferes with ASan since they
  // both need to use LD_PRELOAD.
  // TODO(b/238743201): This test consistently breaks with code coverage
  // enabled. That should be fixed.
  if (kCompiledWithCoverage || running_with_asan())
    GTEST_SKIP();

  ScopedMinijail j(minijail_new());
  // Use the preload library from this test build.
  set_preload_path(j.get());

  char* argv[4];
  argv[0] = const_cast<char*>(kCatPath);
  argv[1] = NULL;

  pid_t pid;
  int child_stdin, child_stdout;
  int mj_run_ret = minijail_run_pid_pipes(j.get(), argv[0], argv, &pid,
                                          &child_stdin, &child_stdout, NULL);
  EXPECT_EQ(mj_run_ret, 0);

  char teststr[] = "test\n";
  const size_t teststr_len = strlen(teststr);
  ssize_t write_ret = write(child_stdin, teststr, teststr_len);
  EXPECT_EQ(write_ret, static_cast<ssize_t>(teststr_len));

  char buf[kBufferSize] = {};
  ssize_t read_ret = read(child_stdout, buf, sizeof(buf) - 1);
  EXPECT_EQ(read_ret, static_cast<ssize_t>(teststr_len));
  EXPECT_STREQ(buf, teststr);

  int status;
  EXPECT_EQ(kill(pid, SIGTERM), 0);
  EXPECT_EQ(waitpid(pid, &status, 0), pid);
  ASSERT_TRUE(WIFSIGNALED(status));
  EXPECT_EQ(WTERMSIG(status), SIGTERM);

  argv[0] = const_cast<char*>(kShellPath);
  argv[1] = "-c";
  argv[2] = "echo \"${TEST_PARENT+set}|${TEST_VAR}\" >&2";
  argv[3] = nullptr;

  char* envp[2];
  envp[0] = "TEST_VAR=test";
  envp[1] = NULL;

  // Set a canary env var in the parent that should not be present in the child.
  ASSERT_EQ(setenv("TEST_PARENT", "test", 1 /*overwrite*/), 0);

  int child_stderr;
  mj_run_ret =
      minijail_run_env_pid_pipes(j.get(), argv[0], argv, envp, &pid,
                                 &child_stdin, &child_stdout, &child_stderr);
  EXPECT_EQ(mj_run_ret, 0);

  memset(buf, 0, sizeof(buf));
  read_ret = read(child_stderr, buf, sizeof(buf) - 1);
  EXPECT_GE(read_ret, 0);
  EXPECT_STREQ(buf, "|test\n");

  EXPECT_EQ(waitpid(pid, &status, 0), pid);
  ASSERT_TRUE(WIFEXITED(status));
  EXPECT_EQ(WEXITSTATUS(status), 0);
}

TEST(Test, preload_clears_logging_env_var_for_child) {
  if (kCompiledWithCoverage || running_with_asan())
    GTEST_SKIP();

  ScopedMinijail j(minijail_new());
  set_preload_path(j.get());

  char* argv[4];
  argv[0] = const_cast<char*>(kShellPath);
  argv[1] = "-c";
  argv[2] = "env | grep '^__MINIJAIL_LOGGING=' || echo missing";
  argv[3] = nullptr;

  char* envp[2];
  envp[0] = "__MINIJAIL_LOGGING=stderr";
  envp[1] = nullptr;

  pid_t pid;
  int child_stdin, child_stdout;
  int mj_run_ret =
      minijail_run_env_pid_pipes(j.get(), argv[0], argv, envp, &pid,
                                 &child_stdin, &child_stdout, nullptr);
  ASSERT_EQ(mj_run_ret, 0);

  ASSERT_EQ(close(child_stdin), 0);

  char buf[kBufferSize] = {};
  ssize_t read_ret = read(child_stdout, buf, sizeof(buf) - 1);
  ASSERT_GT(read_ret, 0);
  EXPECT_STREQ(buf, "missing\n");
  ASSERT_EQ(close(child_stdout), 0);

  int status;
  EXPECT_EQ(waitpid(pid, &status, 0), pid);
  ASSERT_TRUE(WIFEXITED(status));
  EXPECT_EQ(WEXITSTATUS(status), 0);
}

TEST(Test, test_minijail_no_clobber_fds) {
  int dev_null = open("/dev/null", O_RDONLY);
  ASSERT_NE(dev_null, -1);

  ScopedMinijail j(minijail_new());

  // Keep stderr.
  minijail_preserve_fd(j.get(), 2, 2);
  // Create a lot of mappings to dev_null to possibly clobber libminijail.c fds.
  for (int i = 3; i < 15; ++i) {
    minijail_preserve_fd(j.get(), dev_null, i);
  }

  char* argv[4];
  argv[0] = const_cast<char*>(kShellPath);
  argv[1] = "-c";
  argv[2] = "echo Hello; read line1; echo \"${line1}\" >&2";
  argv[3] = nullptr;

  pid_t pid;
  int child_stdin;
  int child_stdout;
  int child_stderr;
  int mj_run_ret = minijail_run_pid_pipes_no_preload(
      j.get(), argv[0], argv, &pid, &child_stdin, &child_stdout, &child_stderr);
  EXPECT_EQ(mj_run_ret, 0);

  char buf[kBufferSize];
  ssize_t read_ret = read(child_stdout, buf, sizeof(buf));
  EXPECT_GE(read_ret, 0);
  buf[read_ret] = '\0';
  EXPECT_STREQ(buf, "Hello\n");

  constexpr char to_write[] = "test in and err\n";
  ssize_t write_ret = write(child_stdin, to_write, sizeof(to_write));
  EXPECT_EQ(write_ret, sizeof(to_write));

  read_ret = read(child_stderr, buf, sizeof(buf));
  EXPECT_GE(read_ret, 0);
  buf[read_ret] = '\0';
  EXPECT_STREQ(buf, to_write);

  int status;
  waitpid(pid, &status, 0);
  ASSERT_TRUE(WIFEXITED(status));
  EXPECT_EQ(WEXITSTATUS(status), 0);

  close(dev_null);
}

TEST(Test, test_minijail_no_fd_leaks) {
  pid_t pid;
  int child_stdout;
  int mj_run_ret;
  ssize_t read_ret;
  char buf[kBufferSize];
  char script[kBufferSize];
  int status;
  char* argv[4];

  int dev_null = open("/dev/null", O_RDONLY);
  ASSERT_NE(dev_null, -1);
  snprintf(script, sizeof(script),
           "[ -e /proc/self/fd/%d ] && echo yes || echo no", dev_null);

  struct minijail* j = minijail_new();

  argv[0] = const_cast<char*>(kShellPath);
  argv[1] = "-c";
  argv[2] = script;
  argv[3] = NULL;
  mj_run_ret = minijail_run_pid_pipes_no_preload(j, argv[0], argv, &pid, NULL,
                                                 &child_stdout, NULL);
  EXPECT_EQ(mj_run_ret, 0);

  read_ret = read(child_stdout, buf, sizeof(buf));
  EXPECT_GE(read_ret, 0);
  buf[read_ret] = '\0';
  EXPECT_STREQ(buf, "yes\n");

  waitpid(pid, &status, 0);
  ASSERT_TRUE(WIFEXITED(status));
  EXPECT_EQ(WEXITSTATUS(status), 0);

  minijail_close_open_fds(j);
  mj_run_ret = minijail_run_pid_pipes_no_preload(j, argv[0], argv, &pid, NULL,
                                                 &child_stdout, NULL);
  EXPECT_EQ(mj_run_ret, 0);

  read_ret = read(child_stdout, buf, sizeof(buf));
  EXPECT_GE(read_ret, 0);
  buf[read_ret] = '\0';
  EXPECT_STREQ(buf, "no\n");

  waitpid(pid, &status, 0);
  ASSERT_TRUE(WIFEXITED(status));
  EXPECT_EQ(WEXITSTATUS(status), 0);

  minijail_destroy(j);

  close(dev_null);
}

TEST(Test, test_minijail_fork) {
  pid_t mj_fork_ret;
  int status;
  int pipe_fds[2];
  ssize_t pid_size = sizeof(mj_fork_ret);

  ScopedMinijail j(minijail_new());

  ASSERT_EQ(pipe(pipe_fds), 0);

  mj_fork_ret = minijail_fork(j.get());
  ASSERT_GE(mj_fork_ret, 0);
  if (mj_fork_ret == 0) {
    pid_t pid_in_parent;
    // Wait for the parent to tell us the pid in the parent namespace.
    ASSERT_EQ(read(pipe_fds[0], &pid_in_parent, pid_size), pid_size);
    ASSERT_EQ(pid_in_parent, getpid());
    exit(0);
  }

  EXPECT_EQ(write(pipe_fds[1], &mj_fork_ret, pid_size), pid_size);
  waitpid(mj_fork_ret, &status, 0);
  ASSERT_TRUE(WIFEXITED(status));
  EXPECT_EQ(WEXITSTATUS(status), 0);
}

static int early_exit(void* payload) {
  exit(static_cast<int>(reinterpret_cast<intptr_t>(payload)));
}

TEST(Test, test_minijail_callback) {
  pid_t pid;
  int mj_run_ret;
  int status;
  char* argv[2];
  int exit_code = 42;

  struct minijail* j = minijail_new();

  status = minijail_add_hook(j, &early_exit, reinterpret_cast<void*>(exit_code),
                             MINIJAIL_HOOK_EVENT_PRE_DROP_CAPS);
  EXPECT_EQ(status, 0);

  argv[0] = const_cast<char*>(kCatPath);
  argv[1] = NULL;
  mj_run_ret = minijail_run_pid_pipes_no_preload(j, argv[0], argv, &pid, NULL,
                                                 NULL, NULL);
  EXPECT_EQ(mj_run_ret, 0);

  status = minijail_wait(j);
  EXPECT_EQ(status, exit_code);

  minijail_destroy(j);
}

TEST(Test, test_minijail_preserve_fd) {
  int mj_run_ret;
  int status;
  char* argv[2];
  char teststr[] = "test\n";
  size_t teststr_len = strlen(teststr);
  int read_pipe[2];
  int write_pipe[2];
  char buf[1024];

  struct minijail* j = minijail_new();

  status = pipe(read_pipe);
  ASSERT_EQ(status, 0);
  status = pipe(write_pipe);
  ASSERT_EQ(status, 0);

  status = minijail_preserve_fd(j, write_pipe[0], STDIN_FILENO);
  ASSERT_EQ(status, 0);
  status = minijail_preserve_fd(j, read_pipe[1], STDOUT_FILENO);
  ASSERT_EQ(status, 0);
  minijail_close_open_fds(j);

  argv[0] = const_cast<char*>(kCatPath);
  argv[1] = NULL;
  mj_run_ret = minijail_run_no_preload(j, argv[0], argv);
  EXPECT_EQ(mj_run_ret, 0);

  close(write_pipe[0]);
  status = write(write_pipe[1], teststr, teststr_len);
  EXPECT_EQ(status, (int)teststr_len);
  close(write_pipe[1]);

  close(read_pipe[1]);
  status = read(read_pipe[0], buf, 8);
  EXPECT_EQ(status, (int)teststr_len);
  buf[teststr_len] = 0;
  EXPECT_STREQ(buf, teststr);

  status = minijail_wait(j);
  EXPECT_EQ(status, 0);

  minijail_destroy(j);
}

TEST(Test, test_minijail_reset_signal_mask) {
  struct minijail* j = minijail_new();

  sigset_t original_signal_mask;
  {
    sigset_t signal_mask;
    ASSERT_EQ(0, sigemptyset(&signal_mask));
    ASSERT_EQ(0, sigaddset(&signal_mask, SIGUSR1));
    ASSERT_EQ(0, sigprocmask(SIG_SETMASK, &signal_mask, &original_signal_mask));
  }

  minijail_reset_signal_mask(j);

  pid_t mj_fork_ret = minijail_fork(j);
  ASSERT_GE(mj_fork_ret, 0);
  if (mj_fork_ret == 0) {
    sigset_t signal_mask;
    ASSERT_EQ(0, sigprocmask(SIG_SETMASK, NULL, &signal_mask));
    ASSERT_EQ(0, sigismember(&signal_mask, SIGUSR1));
    minijail_destroy(j);
    exit(0);
  }

  ASSERT_EQ(0, sigprocmask(SIG_SETMASK, &original_signal_mask, NULL));

  int status;
  waitpid(mj_fork_ret, &status, 0);
  ASSERT_TRUE(WIFEXITED(status));
  EXPECT_EQ(WEXITSTATUS(status), 0);

  minijail_destroy(j);
}

TEST(Test, test_minijail_reset_signal_handlers) {
  struct minijail* j = minijail_new();

  ASSERT_EQ(SIG_DFL, signal(SIGUSR1, SIG_DFL));
  ASSERT_EQ(SIG_DFL, signal(SIGUSR1, SIG_IGN));
  ASSERT_EQ(SIG_IGN, signal(SIGUSR1, SIG_IGN));

  minijail_reset_signal_handlers(j);

  pid_t mj_fork_ret = minijail_fork(j);
  ASSERT_GE(mj_fork_ret, 0);
  if (mj_fork_ret == 0) {
    ASSERT_EQ(SIG_DFL, signal(SIGUSR1, SIG_DFL));
    minijail_destroy(j);
    exit(0);
  }

  ASSERT_NE(SIG_ERR, signal(SIGUSR1, SIG_DFL));

  int status;
  waitpid(mj_fork_ret, &status, 0);
  ASSERT_TRUE(WIFEXITED(status));
  EXPECT_EQ(WEXITSTATUS(status), 0);

  minijail_destroy(j);
}

// Test that bind mounting onto a non-existing location works.
TEST(Test, test_bind_mount_nonexistent_dest) {
  TemporaryDir dir;
  ASSERT_TRUE(dir.is_valid());

  // minijail_bind() expects absolute paths, but TemporaryDir::path can return
  // relative paths on Linux.
  std::string path = dir.path;
  if (!is_android()) {
    std::string cwd(getcwd(NULL, 0));
    path = cwd + "/" + path;
  }

  std::string path_src = path + "/src";
  std::string path_dest = path + "/dest";

  EXPECT_EQ(mkdir(path_src.c_str(), 0700), 0);

  ScopedMinijail j(minijail_new());
  int bind_res = minijail_bind(j.get(), path_src.c_str(), path_dest.c_str(),
                               0 /*writable*/);
  EXPECT_EQ(bind_res, 0);
}

// Test that bind mounting with a symlink behaves according to build-time
// configuration.
TEST(Test, test_bind_mount_symlink) {
  TemporaryDir dir;
  ASSERT_TRUE(dir.is_valid());

  // minijail_bind() expects absolute paths, but TemporaryDir::path can return
  // relative paths on Linux.
  std::string path = dir.path;
  if (!is_android()) {
    std::string cwd(getcwd(NULL, 0));
    path = cwd + "/" + path;
  }

  std::string path_src = path + "/src";
  std::string path_dest = path + "/dest";
  std::string path_sym = path + "/symlink";

  EXPECT_EQ(mkdir(path_src.c_str(), 0700), 0);
  EXPECT_EQ(mkdir(path_dest.c_str(), 0700), 0);
  EXPECT_EQ(symlink(path_src.c_str(), path_sym.c_str()), 0);

  ScopedMinijail j(minijail_new());
  int bind_res = minijail_bind(j.get(), path_sym.c_str(), path_dest.c_str(),
                               0 /*writable*/);
  if (block_symlinks_in_bindmount_paths()) {
    EXPECT_NE(bind_res, 0);
  } else {
    EXPECT_EQ(bind_res, 0);
  }
  EXPECT_EQ(unlink(path_sym.c_str()), 0);
}

// Check for error when trying to enter a user namespace without a pid
// namespace.
TEST(Test, test_user_ns_without_pid_ns) {
  ScopedMinijail j(minijail_new());
  minijail_namespace_user(j.get());

  ASSERT_EXIT((void)minijail_fork(j.get()), ::testing::KilledBySignal(6),
              "user namespaces in Minijail require a PID namespace");
}

namespace {

// Tests that require userns access.
// Android unit tests don't currently support entering user namespaces as
// unprivileged users due to having an older kernel.  ChromeOS unit tests
// don't support it either due to being in a chroot environment (see man 2
// clone for more information about failure modes with the CLONE_NEWUSER flag).
class NamespaceTest : public ::testing::Test {
 protected:
  static void SetUpTestSuite() { userns_supported_ = UsernsSupported(); }

  // Whether userns is supported.
  static bool userns_supported_;

  static bool UsernsSupported() {
    pid_t pid = fork();
    if (pid == -1)
      pdie("could not fork");

    // Check that unshare(CLONE_NEWUSER) works.
    if (pid == 0)
      _exit(unshare(CLONE_NEWUSER) == 0 ? 0 : 1);

    // Check that /proc/[pid]/uid_map can be opened. When pivot_root is used to
    // enter CrOS SDK chroot, unshare() works, but libminijail fails to open
    // /proc/[pid]/uid_map because its owner uid and gid are set to 0.
    char* filename = nullptr;
    if (asprintf(&filename, "/proc/%d/uid_map", pid) == -1)
      die("asprintf failed");
    ScopedStr filename_deleter(filename);
    bool fd_is_valid =
        ScopedFD(open(filename, O_WRONLY | O_CLOEXEC)).get() != -1;

    int status;
    if (waitpid(pid, &status, 0) < 0)
      pdie("could not wait");

    if (!WIFEXITED(status))
      die("child did not exit properly: %#x", status);

    bool ret = WEXITSTATUS(status) == 0 && fd_is_valid;
    if (!ret)
      warn("Skipping userns related tests");
    return ret;
  }
};

bool NamespaceTest::userns_supported_;

}  // namespace

TEST_F(NamespaceTest, test_tmpfs_userns) {
  int mj_run_ret;
  int status;
  char* argv[4];
  char uidmap[kBufferSize], gidmap[kBufferSize];
  constexpr uid_t kTargetUid = 1000;  // Any non-zero value will do.
  constexpr gid_t kTargetGid = 1000;

  if (!userns_supported_)
    GTEST_SKIP();

  struct minijail* j = minijail_new();

  minijail_namespace_pids(j);
  minijail_namespace_vfs(j);
  minijail_mount_tmp(j);
  minijail_run_as_init(j);

  // Perform userns mapping.
  minijail_namespace_user(j);
  snprintf(uidmap, sizeof(uidmap), "%d %d 1", kTargetUid, getuid());
  snprintf(gidmap, sizeof(gidmap), "%d %d 1", kTargetGid, getgid());
  minijail_change_uid(j, kTargetUid);
  minijail_change_gid(j, kTargetGid);
  minijail_uidmap(j, uidmap);
  minijail_gidmap(j, gidmap);
  minijail_namespace_user_disable_setgroups(j);

  argv[0] = const_cast<char*>(kShellPath);
  argv[1] = "-c";
  argv[2] = "exec touch /tmp/foo";
  argv[3] = NULL;
  mj_run_ret = minijail_run_no_preload(j, argv[0], argv);
  EXPECT_EQ(mj_run_ret, 0);

  status = minijail_wait(j);
  EXPECT_EQ(status, 0);

  minijail_destroy(j);
}

TEST_F(NamespaceTest, test_namespaces) {
  constexpr char teststr[] = "test\n";

  // TODO(crbug.com/895875): The preload library interferes with ASan since they
  // both need to use LD_PRELOAD.
  if (!userns_supported_ || running_with_asan())
    GTEST_SKIP();

  std::string uidmap = "0 " + std::to_string(getuid()) + " 1";
  std::string gidmap = "0 " + std::to_string(getgid()) + " 1";

  const std::vector<std::string> namespace_names = {"pid", "mnt",    "user",
                                                    "net", "cgroup", "uts"};
  // Grab the set of namespaces outside the container.
  std::map<std::string, std::string> init_namespaces =
      GetNamespaces(getpid(), namespace_names);
  std::function<void(struct minijail*)> test_functions[] = {
      [](struct minijail* j attribute_unused) {},
      [](struct minijail* j) {
        minijail_mount(j, "/", "/", "", MS_BIND | MS_REC | MS_RDONLY);
        minijail_enter_pivot_root(j, "/tmp");
      },
      [](struct minijail* j) { minijail_enter_chroot(j, "/"); },
  };

  // This test is run with and without the preload library.
  for (const auto& run_function :
       {minijail_run_pid_pipes, minijail_run_pid_pipes_no_preload}) {
    for (const auto& test_function : test_functions) {
      ScopedMinijail j(minijail_new());
      set_preload_path(j.get());

      // Enter all the namespaces we can.
      minijail_namespace_cgroups(j.get());
      minijail_namespace_net(j.get());
      minijail_namespace_pids(j.get());
      minijail_namespace_user(j.get());
      minijail_namespace_vfs(j.get());
      minijail_namespace_uts(j.get());

      // Set up the user namespace.
      minijail_uidmap(j.get(), uidmap.c_str());
      minijail_gidmap(j.get(), gidmap.c_str());
      minijail_namespace_user_disable_setgroups(j.get());

      minijail_close_open_fds(j.get());
      test_function(j.get());

      char* const argv[] = {const_cast<char*>(kCatPath), nullptr};
      pid_t container_pid;
      int child_stdin, child_stdout;
      int mj_run_ret = run_function(j.get(), argv[0], argv, &container_pid,
                                    &child_stdin, &child_stdout, nullptr);
      EXPECT_EQ(mj_run_ret, 0);

      // Send some data to stdin and read it back to ensure that the child
      // process is running.
      const size_t teststr_len = strlen(teststr);
      ssize_t write_ret = write(child_stdin, teststr, teststr_len);
      EXPECT_EQ(write_ret, static_cast<ssize_t>(teststr_len));

      char buf[kBufferSize];
      ssize_t read_ret = read(child_stdout, buf, 8);
      EXPECT_EQ(read_ret, static_cast<ssize_t>(teststr_len));
      buf[teststr_len] = 0;
      EXPECT_STREQ(buf, teststr);

      // Grab the set of namespaces in every container process. They must not
      // match the ones in the init namespace, and they must all match each
      // other.
      std::map<std::string, std::string> container_namespaces =
          GetNamespaces(container_pid, namespace_names);
      EXPECT_NE(container_namespaces, init_namespaces);
      for (pid_t pid : GetProcessSubtreePids(container_pid))
        EXPECT_EQ(container_namespaces, GetNamespaces(pid, namespace_names));

      EXPECT_EQ(0, close(child_stdin));

      int status = minijail_wait(j.get());
      EXPECT_EQ(status, 0);
    }
  }
}

TEST_F(NamespaceTest, test_bind_mount_symlink_dest) {
  if (!userns_supported_ || running_with_asan())
    GTEST_SKIP();

  TemporaryDir chroot_dir;
  ASSERT_TRUE(chroot_dir.is_valid());
  TemporaryFile src_file;
  ASSERT_TRUE(src_file.is_valid());

  std::string cwd;
  if (!is_android()) {
    char* cwd_buf = getcwd(NULL, 0);
    ASSERT_NE(cwd_buf, nullptr);
    cwd = std::string(cwd_buf) + "/";
    free(cwd_buf);
  }
  std::string chroot_path = cwd + chroot_dir.path;
  std::string src_path = cwd + src_file.path;

  std::string chroot_etc = chroot_path + "/etc";
  ASSERT_EQ(mkdir(chroot_etc.c_str(), 0755), 0);

  std::string symlink_path = chroot_etc + "/resolv.conf";
  ASSERT_EQ(symlink("../run/shill/resolv.conf", symlink_path.c_str()), 0);

  std::string chroot_run = chroot_path + "/run";
  ASSERT_EQ(mkdir(chroot_run.c_str(), 0755), 0);

  const char test_content[] = "nameserver 8.8.8.8\n";
  int fd = open(src_path.c_str(), O_WRONLY | O_CLOEXEC);
  ASSERT_GE(fd, 0);
  ASSERT_EQ(write(fd, test_content, strlen(test_content)),
            (ssize_t)strlen(test_content));
  close(fd);

  std::string uidmap = "0 " + std::to_string(getuid()) + " 1";
  std::string gidmap = "0 " + std::to_string(getgid()) + " 1";

  ScopedMinijail j(minijail_new());
  minijail_namespace_pids(j.get());
  minijail_run_as_init(j.get());
  minijail_namespace_user(j.get());
  minijail_namespace_vfs(j.get());
  minijail_uidmap(j.get(), uidmap.c_str());
  minijail_gidmap(j.get(), gidmap.c_str());
  minijail_namespace_user_disable_setgroups(j.get());

  minijail_enter_chroot(j.get(), chroot_path.c_str());

  ASSERT_EQ(minijail_bind(j.get(), src_path.c_str(), "/etc/resolv.conf", 0), 0);

  // There is no /bin/true inside the empty chroot, so minijail_wait() returns
  // MINIJAIL_ERR_NO_COMMAND after mount setup succeeds.
  char* const argv[] = {const_cast<char*>("/bin/true"), nullptr};
  pid_t pid;
  int mj_run_ret = minijail_run_pid_pipes_no_preload(
      j.get(), argv[0], argv, &pid, nullptr, nullptr, nullptr);
  ASSERT_EQ(mj_run_ret, 0);

  int status = minijail_wait(j.get());
  EXPECT_EQ(status, MINIJAIL_ERR_NO_COMMAND);

  std::string expected_target_path = chroot_run + "/shill/resolv.conf";
  struct stat st;
  EXPECT_EQ(stat(expected_target_path.c_str(), &st), 0);
  EXPECT_TRUE(S_ISREG(st.st_mode));

  EXPECT_EQ(unlink(expected_target_path.c_str()), 0);
  EXPECT_EQ(rmdir((chroot_run + "/shill").c_str()), 0);
  EXPECT_EQ(unlink(symlink_path.c_str()), 0);
}

// An intermediate symlink in the mount destination must not let the mount
// target be created outside the chroot.
TEST_F(NamespaceTest, test_bind_mount_intermediate_symlink_dest) {
  if (!userns_supported_ || running_with_asan())
    GTEST_SKIP();

  TemporaryDir chroot_dir;
  ASSERT_TRUE(chroot_dir.is_valid());
  TemporaryDir outside_dir;
  ASSERT_TRUE(outside_dir.is_valid());
  TemporaryFile src_file;
  ASSERT_TRUE(src_file.is_valid());

  std::string cwd;
  if (!is_android()) {
    char* cwd_buf = getcwd(NULL, 0);
    ASSERT_NE(cwd_buf, nullptr);
    cwd = std::string(cwd_buf) + "/";
    free(cwd_buf);
  }
  std::string chroot_path = cwd + chroot_dir.path;
  std::string outside_path = cwd + outside_dir.path;
  std::string src_path = cwd + src_file.path;

  std::string chroot_run = chroot_path + "/run";
  ASSERT_EQ(mkdir(chroot_run.c_str(), 0755), 0);
  ASSERT_EQ(symlink(outside_path.c_str(), (chroot_run + "/foo").c_str()), 0);
  ASSERT_EQ(symlink(("../../.." + outside_path).c_str(),
                    (chroot_run + "/bar").c_str()),
            0);
  ASSERT_EQ(symlink("loop_b", (chroot_run + "/loop_a").c_str()), 0);
  ASSERT_EQ(symlink("loop_a", (chroot_run + "/loop_b").c_str()), 0);

  std::string uidmap = "0 " + std::to_string(getuid()) + " 1";
  std::string gidmap = "0 " + std::to_string(getgid()) + " 1";

  // 1. Absolute intermediate symlink is resolved relative to chroot_path.
  {
    ScopedMinijail j(minijail_new());
    minijail_namespace_pids(j.get());
    minijail_run_as_init(j.get());
    minijail_namespace_user(j.get());
    minijail_namespace_vfs(j.get());
    minijail_uidmap(j.get(), uidmap.c_str());
    minijail_gidmap(j.get(), gidmap.c_str());
    minijail_namespace_user_disable_setgroups(j.get());
    minijail_enter_chroot(j.get(), chroot_path.c_str());
    ASSERT_EQ(minijail_bind(j.get(), src_path.c_str(), "/run/foo/escape", 0),
              0);

    char* const argv[] = {const_cast<char*>("/bin/true"), nullptr};
    pid_t pid;
    ASSERT_EQ(minijail_run_pid_pipes_no_preload(j.get(), argv[0], argv, &pid,
                                                nullptr, nullptr, nullptr),
              0);
    EXPECT_EQ(minijail_wait(j.get()), MINIJAIL_ERR_NO_COMMAND);

    struct stat st;
    std::string escaped_path = outside_path + "/escape";
    EXPECT_NE(lstat(escaped_path.c_str(), &st), 0);
    unlink(escaped_path.c_str());

    std::string contained_path = chroot_path + outside_path + "/escape";
    EXPECT_EQ(lstat(contained_path.c_str(), &st), 0);
    EXPECT_TRUE(S_ISREG(st.st_mode));

    unlink(contained_path.c_str());
    std::string dir = chroot_path + outside_path;
    while (dir.size() > chroot_path.size() && rmdir(dir.c_str()) == 0)
      dir.resize(dir.rfind('/'));
  }

  // 2. Relative intermediate symlink attempting to climb above chroot_path is
  // rejected with MINIJAIL_ERR_MOUNT.
  {
    ScopedMinijail j(minijail_new());
    minijail_namespace_pids(j.get());
    minijail_run_as_init(j.get());
    minijail_namespace_user(j.get());
    minijail_namespace_vfs(j.get());
    minijail_uidmap(j.get(), uidmap.c_str());
    minijail_gidmap(j.get(), gidmap.c_str());
    minijail_namespace_user_disable_setgroups(j.get());
    minijail_enter_chroot(j.get(), chroot_path.c_str());
    ASSERT_EQ(minijail_bind(j.get(), src_path.c_str(), "/run/bar/escape", 0),
              0);

    char* const argv[] = {const_cast<char*>("/bin/true"), nullptr};
    pid_t pid;
    ASSERT_EQ(minijail_run_pid_pipes_no_preload(j.get(), argv[0], argv, &pid,
                                                nullptr, nullptr, nullptr),
              0);
    EXPECT_EQ(minijail_wait(j.get()), MINIJAIL_ERR_MOUNT);

    struct stat st;
    std::string escaped_path = outside_path + "/escape";
    EXPECT_NE(lstat(escaped_path.c_str(), &st), 0);
  }

  // 3. Symlink loop is rejected with MINIJAIL_ERR_MOUNT.
  {
    ScopedMinijail j(minijail_new());
    minijail_namespace_pids(j.get());
    minijail_run_as_init(j.get());
    minijail_namespace_user(j.get());
    minijail_namespace_vfs(j.get());
    minijail_uidmap(j.get(), uidmap.c_str());
    minijail_gidmap(j.get(), gidmap.c_str());
    minijail_namespace_user_disable_setgroups(j.get());
    minijail_enter_chroot(j.get(), chroot_path.c_str());
    ASSERT_EQ(
        minijail_bind(j.get(), src_path.c_str(), "/run/loop_a/escape", 0), 0);

    char* const argv[] = {const_cast<char*>("/bin/true"), nullptr};
    pid_t pid;
    ASSERT_EQ(minijail_run_pid_pipes_no_preload(j.get(), argv[0], argv, &pid,
                                                nullptr, nullptr, nullptr),
              0);
    EXPECT_EQ(minijail_wait(j.get()), MINIJAIL_ERR_MOUNT);
  }

  unlink((chroot_run + "/foo").c_str());
  unlink((chroot_run + "/bar").c_str());
  unlink((chroot_run + "/loop_a").c_str());
  unlink((chroot_run + "/loop_b").c_str());
}

// Removing a bind-mount source after minijail_bind() when the destination
// already exists must fail mount setup instead of returning 0 from mount_one().
TEST_F(NamespaceTest, test_bind_mount_missing_src_existing_dest) {
  if (!userns_supported_ || running_with_asan())
    GTEST_SKIP();

  TemporaryDir base_dir;
  ASSERT_TRUE(base_dir.is_valid());
  TemporaryDir chroot_dir;
  ASSERT_TRUE(chroot_dir.is_valid());

  std::string cwd;
  if (!is_android()) {
    char* cwd_buf = getcwd(NULL, 0);
    ASSERT_NE(cwd_buf, nullptr);
    cwd = std::string(cwd_buf) + "/";
    free(cwd_buf);
  }
  std::string src_path = cwd + base_dir.path + "/src";
  std::string chroot_path = cwd + chroot_dir.path;
  std::string dest_path = chroot_path + "/dest";
  ASSERT_EQ(mkdir(src_path.c_str(), 0700), 0);
  ASSERT_EQ(mkdir(dest_path.c_str(), 0755), 0);

  std::string uidmap = "0 " + std::to_string(getuid()) + " 1";
  std::string gidmap = "0 " + std::to_string(getgid()) + " 1";

  ScopedMinijail j(minijail_new());
  minijail_namespace_pids(j.get());
  minijail_run_as_init(j.get());
  minijail_namespace_user(j.get());
  minijail_namespace_vfs(j.get());
  minijail_uidmap(j.get(), uidmap.c_str());
  minijail_gidmap(j.get(), gidmap.c_str());
  minijail_namespace_user_disable_setgroups(j.get());
  minijail_enter_chroot(j.get(), chroot_path.c_str());
  ASSERT_EQ(minijail_bind(j.get(), src_path.c_str(), "/dest", 0), 0);

  ASSERT_EQ(rmdir(src_path.c_str()), 0);

  char* const argv[] = {const_cast<char*>("/bin/true"), nullptr};
  pid_t pid;
  ASSERT_EQ(minijail_run_pid_pipes_no_preload(j.get(), argv[0], argv, &pid,
                                              nullptr, nullptr, nullptr),
            0);
  EXPECT_EQ(minijail_wait(j.get()), MINIJAIL_ERR_MOUNT);

  rmdir(dest_path.c_str());
}

// Replacing a bind-mount source with a symlink after minijail_bind() must fail
// mount setup when bind-mount symlink blocking is enabled.
TEST_F(NamespaceTest, test_bind_mount_symlink_src_after_bind) {
  if (!userns_supported_ || running_with_asan() ||
      !block_symlinks_in_bindmount_paths())
    GTEST_SKIP();

  TemporaryDir base_dir;
  ASSERT_TRUE(base_dir.is_valid());
  TemporaryDir chroot_dir;
  ASSERT_TRUE(chroot_dir.is_valid());

  std::string cwd;
  if (!is_android()) {
    char* cwd_buf = getcwd(NULL, 0);
    ASSERT_NE(cwd_buf, nullptr);
    cwd = std::string(cwd_buf) + "/";
    free(cwd_buf);
  }
  std::string real_src_path = cwd + base_dir.path + "/real_src";
  std::string src_path = cwd + base_dir.path + "/src";
  std::string chroot_path = cwd + chroot_dir.path;
  std::string dest_path = chroot_path + "/dest";
  ASSERT_EQ(mkdir(real_src_path.c_str(), 0700), 0);
  ASSERT_EQ(mkdir(src_path.c_str(), 0700), 0);
  ASSERT_EQ(mkdir(dest_path.c_str(), 0755), 0);

  std::string uidmap = "0 " + std::to_string(getuid()) + " 1";
  std::string gidmap = "0 " + std::to_string(getgid()) + " 1";

  ScopedMinijail j(minijail_new());
  minijail_namespace_pids(j.get());
  minijail_run_as_init(j.get());
  minijail_namespace_user(j.get());
  minijail_namespace_vfs(j.get());
  minijail_uidmap(j.get(), uidmap.c_str());
  minijail_gidmap(j.get(), gidmap.c_str());
  minijail_namespace_user_disable_setgroups(j.get());
  minijail_enter_chroot(j.get(), chroot_path.c_str());
  ASSERT_EQ(minijail_bind(j.get(), src_path.c_str(), "/dest", 0), 0);

  ASSERT_EQ(rmdir(src_path.c_str()), 0);
  ASSERT_EQ(symlink(real_src_path.c_str(), src_path.c_str()), 0);

  char* const argv[] = {const_cast<char*>("/bin/true"), nullptr};
  pid_t pid;
  ASSERT_EQ(minijail_run_pid_pipes_no_preload(j.get(), argv[0], argv, &pid,
                                              nullptr, nullptr, nullptr),
            0);
  EXPECT_EQ(minijail_wait(j.get()), MINIJAIL_ERR_MOUNT);

  unlink(src_path.c_str());
  rmdir(real_src_path.c_str());
  rmdir(dest_path.c_str());
}

TEST_F(NamespaceTest, test_enter_ns) {
  char uidmap[kBufferSize], gidmap[kBufferSize];

  if (!userns_supported_)
    GTEST_SKIP();

  // We first create a child in a new userns so we have privs to run more tests.
  // We can't combine the steps as the kernel disallows many resource sharing
  // from outside the userns.
  struct minijail* j = minijail_new();

  minijail_namespace_vfs(j);
  minijail_namespace_pids(j);
  minijail_run_as_init(j);

  // Perform userns mapping.
  minijail_namespace_user(j);
  snprintf(uidmap, sizeof(uidmap), "0 %d 1", getuid());
  snprintf(gidmap, sizeof(gidmap), "0 %d 1", getgid());
  minijail_uidmap(j, uidmap);
  minijail_gidmap(j, gidmap);
  minijail_namespace_user_disable_setgroups(j);

  pid_t pid = minijail_fork(j);
  if (pid == 0) {
    // Child.
    minijail_destroy(j);

    // Create new namespaces inside this userns which we may enter.
    j = minijail_new();
    minijail_namespace_net(j);
    minijail_namespace_vfs(j);
    pid = minijail_fork(j);
    if (pid == 0) {
      // Child.
      minijail_destroy(j);

      // Finally enter those namespaces.
      j = minijail_new();

      set_preload_path(j);

      minijail_namespace_net(j);
      minijail_namespace_vfs(j);

      minijail_namespace_enter_net(j, "/proc/self/ns/net");
      minijail_namespace_enter_vfs(j, "/proc/self/ns/mnt");

      char* argv[] = {"/bin/true", nullptr};
      EXPECT_EQ(0, minijail_run(j, argv[0], argv));
      EXPECT_EQ(0, minijail_wait(j));
      minijail_destroy(j);
      exit(0);
    } else {
      ASSERT_GT(pid, 0);
      EXPECT_EQ(0, minijail_wait(j));
      minijail_destroy(j);
      exit(0);
    }
  } else {
    ASSERT_GT(pid, 0);
    EXPECT_EQ(0, minijail_wait(j));
    minijail_destroy(j);
  }
}

TEST_F(NamespaceTest, test_remount_all_private) {
  pid_t pid;
  int child_stdout;
  int mj_run_ret;
  ssize_t read_ret;
  char buf[kBufferSize];
  int status;
  char* argv[4];
  char uidmap[kBufferSize], gidmap[kBufferSize];
  constexpr uid_t kTargetUid = 1000;  // Any non-zero value will do.
  constexpr gid_t kTargetGid = 1000;

  if (!userns_supported_)
    GTEST_SKIP();

  struct minijail* j = minijail_new();

  minijail_namespace_pids(j);
  minijail_namespace_vfs(j);
  minijail_run_as_init(j);

  // Perform userns mapping.
  minijail_namespace_user(j);
  snprintf(uidmap, sizeof(uidmap), "%d %d 1", kTargetUid, getuid());
  snprintf(gidmap, sizeof(gidmap), "%d %d 1", kTargetGid, getgid());
  minijail_change_uid(j, kTargetUid);
  minijail_change_gid(j, kTargetGid);
  minijail_uidmap(j, uidmap);
  minijail_gidmap(j, gidmap);
  minijail_namespace_user_disable_setgroups(j);

  minijail_namespace_vfs(j);
  minijail_remount_mode(j, MS_PRIVATE);

  argv[0] = const_cast<char*>(kShellPath);
  argv[1] = "-c";
  argv[2] =
      "grep -E 'shared:|master:|propagate_from:|unbindable:' "
      "/proc/self/mountinfo";
  argv[3] = NULL;
  mj_run_ret = minijail_run_pid_pipes_no_preload(j, argv[0], argv, &pid, NULL,
                                                 &child_stdout, NULL);
  EXPECT_EQ(mj_run_ret, 0);

  // There should be no output because all mounts should be remounted as
  // private.
  read_ret = read(child_stdout, buf, sizeof(buf));
  EXPECT_EQ(read_ret, 0);

  // grep will exit with 1 if it does not find anything which is what we
  // expect.
  status = minijail_wait(j);
  EXPECT_EQ(status, 1);

  minijail_destroy(j);
}

TEST_F(NamespaceTest, test_fail_to_remount_one_private) {
  int status;
  char uidmap[kBufferSize], gidmap[kBufferSize];
  constexpr uid_t kTargetUid = 1000;  // Any non-zero value will do.
  constexpr gid_t kTargetGid = 1000;

  if (!userns_supported_)
    GTEST_SKIP();

  struct minijail* j = minijail_new();

  minijail_namespace_pids(j);
  minijail_namespace_vfs(j);
  minijail_mount_tmp(j);
  minijail_run_as_init(j);

  // Perform userns mapping.
  minijail_namespace_user(j);
  snprintf(uidmap, sizeof(uidmap), "%d %d 1", kTargetUid, getuid());
  snprintf(gidmap, sizeof(gidmap), "%d %d 1", kTargetGid, getgid());
  minijail_change_uid(j, kTargetUid);
  minijail_change_gid(j, kTargetGid);
  minijail_uidmap(j, uidmap);
  minijail_gidmap(j, gidmap);
  minijail_namespace_user_disable_setgroups(j);

  minijail_namespace_vfs(j);
  minijail_remount_mode(j, MS_SHARED);
  minijail_add_remount(j, "/proc", MS_PRIVATE);

  char* argv[] = {"/bin/true", nullptr};
  minijail_run(j, argv[0], argv);

  status = minijail_wait(j);
  EXPECT_GT(status, 0);

  minijail_destroy(j);
}

TEST_F(NamespaceTest, test_remount_one_shared) {
  pid_t pid;
  int child_stdout;
  int mj_run_ret;
  ssize_t read_ret;
  char buf[kBufferSize * 4];
  int status;
  char* argv[4];
  char uidmap[kBufferSize], gidmap[kBufferSize];
  constexpr uid_t kTargetUid = 1000;  // Any non-zero value will do.
  constexpr gid_t kTargetGid = 1000;

  if (!userns_supported_)
    GTEST_SKIP();

  struct minijail* j = minijail_new();

  minijail_namespace_pids(j);
  minijail_namespace_vfs(j);
  minijail_mount_tmp(j);
  minijail_run_as_init(j);

  // Perform userns mapping.
  minijail_namespace_user(j);
  snprintf(uidmap, sizeof(uidmap), "%d %d 1", kTargetUid, getuid());
  snprintf(gidmap, sizeof(gidmap), "%d %d 1", kTargetGid, getgid());
  minijail_change_uid(j, kTargetUid);
  minijail_change_gid(j, kTargetGid);
  minijail_uidmap(j, uidmap);
  minijail_gidmap(j, gidmap);
  minijail_namespace_user_disable_setgroups(j);

  minijail_namespace_vfs(j);
  minijail_remount_mode(j, MS_PRIVATE);
  minijail_add_remount(j, "/proc", MS_SHARED);

  argv[0] = const_cast<char*>(kShellPath);
  argv[1] = "-c";
  argv[2] = "grep -E 'shared:' /proc/self/mountinfo";
  argv[3] = NULL;
  mj_run_ret = minijail_run_pid_pipes_no_preload(j, argv[0], argv, &pid, NULL,
                                                 &child_stdout, NULL);
  EXPECT_EQ(mj_run_ret, 0);

  // There should be no output because all mounts should be remounted as
  // private.
  read_ret = read(child_stdout, buf, sizeof(buf));
  EXPECT_GE(read_ret, 0);
  buf[read_ret] = '\0';
  EXPECT_NE(std::string(buf).find("/proc"), std::string::npos);

  status = minijail_wait(j);
  EXPECT_EQ(status, 0);

  minijail_destroy(j);
}

// Test that using minijail_mount() for bind mounts works.
TEST_F(NamespaceTest, test_remount_ro_using_mount) {
  int status;
  char uidmap[kBufferSize], gidmap[kBufferSize];
  constexpr uid_t kTargetUid = 1000;  // Any non-zero value will do.
  constexpr gid_t kTargetGid = 1000;

  if (!userns_supported_)
    GTEST_SKIP();

  struct minijail* j = minijail_new();

  minijail_namespace_pids(j);
  minijail_namespace_vfs(j);
  minijail_mount_tmp(j);
  minijail_run_as_init(j);

  // Perform userns mapping.
  minijail_namespace_user(j);
  snprintf(uidmap, sizeof(uidmap), "%d %d 1", kTargetUid, getuid());
  snprintf(gidmap, sizeof(gidmap), "%d %d 1", kTargetGid, getgid());
  minijail_change_uid(j, kTargetUid);
  minijail_change_gid(j, kTargetGid);
  minijail_uidmap(j, uidmap);
  minijail_gidmap(j, gidmap);
  minijail_namespace_user_disable_setgroups(j);

  // Perform a RO remount using minijail_mount().
  minijail_mount(j, "none", "/", "none", MS_REMOUNT | MS_BIND | MS_RDONLY);

  char* argv[] = {"/bin/true", nullptr};
  minijail_run_no_preload(j, argv[0], argv);

  status = minijail_wait(j);
  EXPECT_EQ(status, 0);

  minijail_destroy(j);
}

namespace {

constexpr char kInvokeDevIoctlCmd[] = R"(exec python3 -B -c '
import fcntl, termios, ctypes, sys
try:
  fd = open("/dev/zero", "r")
except OSError as e:
  sys.exit(100 + e.errno)
try:
  fcntl.ioctl(fd, termios.FIONREAD, b" " * ctypes.sizeof(ctypes.c_int))
except OSError as e:
  if e.errno == 25:
    sys.exit(0)
  else:
    sys.exit(200 + e.errno)
')";

int RunIoctlTestProcess(struct minijail* j) {
  char* argv[4];
  argv[0] = const_cast<char*>(kShellPath);
  argv[1] = "-c";
  argv[2] = const_cast<char*>(kInvokeDevIoctlCmd);
  argv[3] = NULL;
  int run_ret = minijail_run_no_preload(j, argv[0], argv);
  if (run_ret != 0) {
    return run_ret;
  }
  return minijail_wait(j);
}

// Tests that require Landlock support.
//
// These subclass NamespaceTest because they also require  userns access.
// TODO(akhna): ideally, Landlock unit tests should be able to run w/o
// namespace_pids or namespace_user.
class LandlockTest : public NamespaceTest {
 protected:
  static void SetUpTestSuite() {
    NamespaceTest::SetUpTestSuite();
    run_landlock_tests_ = LandlockSupported() && userns_supported_;
  }

  // Whether Landlock tests should be run.
  static bool run_landlock_tests_;

  static bool LandlockSupported() {
    // Check the Landlock version w/o creating a ruleset file descriptor.
    const int landlock_version =
        landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    if (landlock_version <= 0) {
      const int err = errno;
      warn("Skipping Landlock tests");
      switch (err) {
        case ENOSYS:
          warn("Landlock not supported by the current kernel.");
          break;
        case EOPNOTSUPP:
          warn("Landlock is currently disabled.");
          break;
      }
      return false;
    }
    return true;
  }

  // Sets up a minijail to make Landlock syscalls and child processes.
  void SetupLandlockTestingNamespaces(struct minijail* j) {
    minijail_namespace_pids(j);
    minijail_namespace_user(j);
  }
};

bool LandlockTest::run_landlock_tests_;

// Constants used in Landlock tests.
constexpr char kBinPath[] = "/bin";
constexpr char kEtcPath[] = "/etc";
constexpr char kLibPath[] = "/lib";
constexpr char kLib64Path[] = "/lib64";
constexpr char kTmpPath[] = "/tmp";
constexpr char kLsPath[] = "/bin/ls";
constexpr char kTestSymlinkScript[] = R"(
      unlink  /tmp/test-sym-link-1;
      ln -s /bin /tmp/test-sym-link-1
    )";

}  // namespace

TEST_F(LandlockTest, test_rule_rx_allow) {
  int mj_run_ret;
  int status;
  char* argv[3];
  if (!run_landlock_tests_)
    GTEST_SKIP();
  ScopedMinijail j(minijail_new());
  SetupLandlockTestingNamespaces(j.get());
  minijail_add_fs_restriction_rx(j.get(), kBinPath);
  minijail_add_fs_restriction_rx(j.get(), kEtcPath);
  minijail_add_fs_restriction_rx(j.get(), kLibPath);
  minijail_add_fs_restriction_rx(j.get(), kLib64Path);

  argv[0] = const_cast<char*>(kLsPath);
  argv[1] = const_cast<char*>(kCatPath);
  argv[2] = NULL;

  mj_run_ret = minijail_run_no_preload(j.get(), argv[0], argv);
  EXPECT_EQ(mj_run_ret, 0);
  status = minijail_wait(j.get());
  EXPECT_EQ(status, 0);
}

TEST_F(LandlockTest, test_rule_rx_deny) {
  int mj_run_ret;
  int status;
  char* argv[3];
  if (!run_landlock_tests_)
    GTEST_SKIP();
  ScopedMinijail j(minijail_new());
  SetupLandlockTestingNamespaces(j.get());
  // Add irrelevant Landlock rule.
  minijail_add_fs_restriction_rx(j.get(), "/var");

  argv[0] = const_cast<char*>(kLsPath);
  argv[1] = const_cast<char*>(kCatPath);
  argv[2] = NULL;

  mj_run_ret = minijail_run_no_preload(j.get(), argv[0], argv);
  EXPECT_EQ(mj_run_ret, 0);
  status = minijail_wait(j.get());
  EXPECT_NE(status, 0);
}

TEST_F(LandlockTest, test_rule_ro_allow) {
  int mj_run_ret;
  int status;
  char* argv[3];
  if (!run_landlock_tests_)
    GTEST_SKIP();
  ScopedMinijail j(minijail_new());
  SetupLandlockTestingNamespaces(j.get());
  minijail_add_fs_restriction_rx(j.get(), kBinPath);
  minijail_add_fs_restriction_rx(j.get(), kEtcPath);
  minijail_add_fs_restriction_rx(j.get(), kLibPath);
  minijail_add_fs_restriction_rx(j.get(), kLib64Path);
  // Add RO rule.
  minijail_add_fs_restriction_ro(j.get(), "/var");

  argv[0] = const_cast<char*>(kLsPath);
  argv[1] = "/var";
  argv[2] = NULL;

  mj_run_ret = minijail_run_no_preload(j.get(), argv[0], argv);
  EXPECT_EQ(mj_run_ret, 0);
  status = minijail_wait(j.get());
  EXPECT_EQ(status, 0);
}

TEST_F(LandlockTest, test_rule_ro_deny) {
  int mj_run_ret;
  int status;
  char* argv[3];
  if (!run_landlock_tests_)
    GTEST_SKIP();
  ScopedMinijail j(minijail_new());
  SetupLandlockTestingNamespaces(j.get());
  minijail_add_fs_restriction_rx(j.get(), kBinPath);
  minijail_add_fs_restriction_rx(j.get(), kEtcPath);
  minijail_add_fs_restriction_rx(j.get(), kLibPath);
  minijail_add_fs_restriction_rx(j.get(), kLib64Path);
  // No RO rule for /var, because we want the cmd to fail.

  argv[0] = const_cast<char*>(kLsPath);
  argv[1] = "/var";
  argv[2] = NULL;

  mj_run_ret = minijail_run_no_preload(j.get(), argv[0], argv);
  EXPECT_EQ(mj_run_ret, 0);
  status = minijail_wait(j.get());
  EXPECT_NE(status, 0);
}

TEST_F(LandlockTest, test_rule_rw_allow) {
  int mj_run_ret;
  int status;
  char* argv[4];
  if (!run_landlock_tests_)
    GTEST_SKIP();
  ScopedMinijail j(minijail_new());
  SetupLandlockTestingNamespaces(j.get());
  minijail_add_fs_restriction_rx(j.get(), kBinPath);
  minijail_add_fs_restriction_rx(j.get(), kEtcPath);
  minijail_add_fs_restriction_rx(j.get(), kLibPath);
  minijail_add_fs_restriction_rx(j.get(), kLib64Path);
  // Add RW Landlock rule.
  minijail_add_fs_restriction_rw(j.get(), kTmpPath);

  argv[0] = const_cast<char*>(kShellPath);
  argv[1] = "-c";
  argv[2] = "exec echo 'bar' > /tmp/baz";
  argv[3] = NULL;

  mj_run_ret = minijail_run_no_preload(j.get(), argv[0], argv);
  EXPECT_EQ(mj_run_ret, 0);
  status = minijail_wait(j.get());
  EXPECT_EQ(status, 0);
}

TEST_F(LandlockTest, test_rule_rw_deny) {
  int mj_run_ret;
  int status;
  char* argv[4];
  if (!run_landlock_tests_)
    GTEST_SKIP();
  ScopedMinijail j(minijail_new());
  SetupLandlockTestingNamespaces(j.get());
  minijail_add_fs_restriction_rx(j.get(), kBinPath);
  minijail_add_fs_restriction_rx(j.get(), kEtcPath);
  minijail_add_fs_restriction_rx(j.get(), kLibPath);
  minijail_add_fs_restriction_rx(j.get(), kLib64Path);
  // No RW rule, because we want the cmd to fail.

  argv[0] = const_cast<char*>(kShellPath);
  argv[1] = "-c";
  argv[2] = "exec echo 'bar' > /tmp/baz";
  argv[3] = NULL;

  mj_run_ret = minijail_run_no_preload(j.get(), argv[0], argv);
  EXPECT_EQ(mj_run_ret, 0);
  status = minijail_wait(j.get());
  EXPECT_NE(status, 0);
}

TEST_F(LandlockTest, test_deny_rule_with_close_open_fds) {
  int mj_run_ret;
  int status;
  char* argv[3];
  if (!run_landlock_tests_)
    GTEST_SKIP();
  ScopedMinijail j(minijail_new());
  SetupLandlockTestingNamespaces(j.get());
  // Make sure Landlock still functions if fds are closed.
  minijail_close_open_fds(j.get());
  // Add irrelevant Landlock rule.
  minijail_add_fs_restriction_rx(j.get(), "/var");

  argv[0] = const_cast<char*>(kLsPath);
  argv[1] = const_cast<char*>(kCatPath);
  argv[2] = NULL;

  mj_run_ret = minijail_run_no_preload(j.get(), argv[0], argv);
  EXPECT_EQ(mj_run_ret, 0);
  status = minijail_wait(j.get());
  // We should see 126 because /bin is not executable.
  EXPECT_EQ(status, 126);
}

TEST_F(LandlockTest, test_fs_rules_disabled) {
  int mj_run_ret;
  int status;
  char* argv[4];
  if (!run_landlock_tests_)
    GTEST_SKIP();
  ScopedMinijail j(minijail_new());
  SetupLandlockTestingNamespaces(j.get());
  minijail_add_fs_restriction_rx(j.get(), kBinPath);
  minijail_disable_fs_restrictions(j.get());

  argv[0] = const_cast<char*>(kShellPath);
  argv[1] = "-c";
  argv[2] = "exec echo 'bar' > /tmp/fs-rules-test";
  argv[3] = NULL;

  mj_run_ret = minijail_run_no_preload(j.get(), argv[0], argv);
  EXPECT_EQ(mj_run_ret, 0);
  status = minijail_wait(j.get());
  // Rules aren't applied, so cmd succeeds.
  EXPECT_EQ(status, 0);
}

TEST_F(LandlockTest, test_fs_rules_availability) {
  char* argv[4];
  int status;
  bool landlock_available;
  // We always run regardless of LandlockSupported() because we would like to
  // test even if Landlock is unavailable.
  if (!UsernsSupported())
    GTEST_SKIP();
  ScopedMinijail j(minijail_new());
  SetupLandlockTestingNamespaces(j.get());
  minijail_add_fs_restriction_rx(j.get(), kBinPath);

  argv[0] = const_cast<char*>(kShellPath);
  argv[1] = "-c";
  argv[2] = "exec echo 'bar' > /tmp/fs-rules-test";
  argv[3] = NULL;

  EXPECT_EQ(minijail_run_no_preload(j.get(), argv[0], argv), 0);
  status = minijail_wait(j.get());

  landlock_available = minijail_is_fs_restriction_available();
  EXPECT_EQ(landlock_available, LandlockSupported());
  if (landlock_available) {
    // Landlock is available, writing rule should fail.
    EXPECT_NE(status, 0);
  } else {
    // Rules aren't effective, so cmd succeeds.
    EXPECT_EQ(status, 0);
  }
}

TEST_F(LandlockTest, test_setup_fs_rules_fd) {
  // Test that the Landlock ruleset FD is set up, because this is important
  // behavior for API users calling minijail_enter() directly.
  if (!run_landlock_tests_)
    GTEST_SKIP();
  ScopedMinijail j(minijail_new());
  SetupLandlockTestingNamespaces(j.get());
  EXPECT_FALSE(minijail_is_fs_restriction_ruleset_initialized(j.get()));

  minijail_add_fs_restriction_rx(j.get(), kBinPath);

  EXPECT_TRUE(minijail_is_fs_restriction_ruleset_initialized(j.get()));
}

TEST_F(LandlockTest, test_rule_allow_symlinks_advanced_rw) {
  int mj_run_ret;
  int status;
  if (!run_landlock_tests_)
    GTEST_SKIP();
  ScopedMinijail j(minijail_new());
  SetupLandlockTestingNamespaces(j.get());
  minijail_add_fs_restriction_rx(j.get(), kBinPath);
  minijail_add_fs_restriction_rx(j.get(), kEtcPath);
  minijail_add_fs_restriction_rx(j.get(), kLibPath);
  minijail_add_fs_restriction_rx(j.get(), kLib64Path);
  minijail_add_fs_restriction_advanced_rw(j.get(), kTmpPath);

  char* const argv[] = {"sh", "-c", const_cast<char*>(kTestSymlinkScript),
                        nullptr};

  mj_run_ret = minijail_run_no_preload(j.get(), kShellPath, argv);
  EXPECT_EQ(mj_run_ret, 0);
  status = minijail_wait(j.get());
  EXPECT_EQ(status, 0);
}

TEST_F(LandlockTest, test_rule_deny_symlinks_basic_rw) {
  int mj_run_ret;
  int status;
  if (!run_landlock_tests_)
    GTEST_SKIP();
  ScopedMinijail j(minijail_new());
  SetupLandlockTestingNamespaces(j.get());
  minijail_add_fs_restriction_rx(j.get(), kBinPath);
  minijail_add_fs_restriction_rx(j.get(), kEtcPath);
  minijail_add_fs_restriction_rx(j.get(), kLibPath);
  minijail_add_fs_restriction_rx(j.get(), kLib64Path);
  minijail_add_fs_restriction_rw(j.get(), kTmpPath);

  char* const argv[] = {"sh", "-c", const_cast<char*>(kTestSymlinkScript),
                        nullptr};

  mj_run_ret = minijail_run_no_preload(j.get(), kShellPath, argv);
  EXPECT_EQ(mj_run_ret, 0);
  status = minijail_wait(j.get());
  EXPECT_NE(status, 0);
}

TEST_F(LandlockTest, test_rule_rx_cannot_write) {
  int mj_run_ret;
  int status;
  char* argv[4];
  if (!run_landlock_tests_)
    GTEST_SKIP();
  ScopedMinijail j(minijail_new());
  SetupLandlockTestingNamespaces(j.get());
  minijail_add_fs_restriction_rx(j.get(), kBinPath);
  minijail_add_fs_restriction_rx(j.get(), kEtcPath);
  minijail_add_fs_restriction_rx(j.get(), kLibPath);
  minijail_add_fs_restriction_rx(j.get(), kLib64Path);
  minijail_add_fs_restriction_rx(j.get(), kTmpPath);

  argv[0] = const_cast<char*>(kShellPath);
  argv[1] = "-c";
  argv[2] = "exec echo 'bar' > /tmp/baz";
  argv[3] = NULL;

  mj_run_ret = minijail_run_no_preload(j.get(), argv[0], argv);
  EXPECT_EQ(mj_run_ret, 0);
  status = minijail_wait(j.get());
  EXPECT_NE(status, 0);
}

TEST_F(LandlockTest, test_rule_ro_cannot_wx) {
  int mj_run_ret;
  int status;
  char* argv[4];
  if (!run_landlock_tests_)
    GTEST_SKIP();
  ScopedMinijail j(minijail_new());
  SetupLandlockTestingNamespaces(j.get());
  minijail_add_fs_restriction_ro(j.get(), kBinPath);
  minijail_add_fs_restriction_ro(j.get(), kEtcPath);
  minijail_add_fs_restriction_ro(j.get(), kLibPath);
  minijail_add_fs_restriction_ro(j.get(), kLib64Path);
  minijail_add_fs_restriction_ro(j.get(), kTmpPath);

  argv[0] = const_cast<char*>(kShellPath);
  argv[1] = "-c";
  argv[2] = "exec echo 'bar' > /tmp/baz";
  argv[3] = NULL;

  mj_run_ret = minijail_run_no_preload(j.get(), argv[0], argv);
  EXPECT_EQ(mj_run_ret, 0);
  status = minijail_wait(j.get());
  EXPECT_NE(status, 0);
}

TEST_F(LandlockTest, test_rule_rw_cannot_exec) {
  int mj_run_ret;
  int status;
  char* argv[4];
  if (!run_landlock_tests_)
    GTEST_SKIP();
  ScopedMinijail j(minijail_new());
  SetupLandlockTestingNamespaces(j.get());
  minijail_add_fs_restriction_rw(j.get(), kBinPath);
  minijail_add_fs_restriction_rw(j.get(), kEtcPath);
  minijail_add_fs_restriction_rw(j.get(), kLibPath);
  minijail_add_fs_restriction_rw(j.get(), kLib64Path);
  minijail_add_fs_restriction_rw(j.get(), kTmpPath);

  argv[0] = const_cast<char*>(kShellPath);
  argv[1] = "-c";
  argv[2] = "exec echo 'bar' > /tmp/baz";
  argv[3] = NULL;

  mj_run_ret = minijail_run_no_preload(j.get(), argv[0], argv);
  EXPECT_EQ(mj_run_ret, 0);
  status = minijail_wait(j.get());
  EXPECT_NE(status, 0);
}

TEST_F(LandlockTest, test_access_default_paths) {
  int mj_run_ret;
  int status;
  char* argv[4];
  if (!run_landlock_tests_)
    GTEST_SKIP();
  ScopedMinijail j(minijail_new());
  SetupLandlockTestingNamespaces(j.get());
  minijail_enable_default_fs_restrictions(j.get());

  argv[0] = const_cast<char*>(kShellPath);
  argv[1] = "-c";
  argv[2] = "exec cat /etc/group";
  argv[3] = NULL;

  mj_run_ret = minijail_run_no_preload(j.get(), argv[0], argv);
  EXPECT_EQ(mj_run_ret, 0);
  status = minijail_wait(j.get());
  EXPECT_EQ(status, 0);
}

TEST_F(LandlockTest, test_cannot_access_default_paths) {
  int mj_run_ret;
  int status;
  char* argv[4];
  if (!run_landlock_tests_)
    GTEST_SKIP();
  ScopedMinijail j(minijail_new());
  SetupLandlockTestingNamespaces(j.get());
  minijail_add_fs_restriction_rw(j.get(), kBinPath);
  minijail_add_fs_restriction_rw(j.get(), kLibPath);
  minijail_add_fs_restriction_rw(j.get(), kLib64Path);
  // No call to minijail_enable_default_fs_restrictions().

  argv[0] = const_cast<char*>(kShellPath);
  argv[1] = "-c";
  argv[2] = "exec cat /etc/group";
  argv[3] = NULL;

  mj_run_ret = minijail_run_no_preload(j.get(), argv[0], argv);
  EXPECT_EQ(mj_run_ret, 0);
  status = minijail_wait(j.get());
  EXPECT_NE(status, 0);
}

// Tests that LANDLOCK_ACCESS_FS_REFER is supported when the kernel supports
// Landlock version ABI=2 (introduced in Linux 5.19).
TEST_F(LandlockTest, test_refer_supported) {
  char* argv[4];
  if (!run_landlock_tests_)
    GTEST_SKIP();
  const int landlock_version =
      landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
  if (landlock_version < LANDLOCK_ABI_FS_REFER_SUPPORTED) {
    GTEST_SKIP() << "Test requires Landlock ABI "
                 << LANDLOCK_ABI_FS_REFER_SUPPORTED
                 << ", but system only supports ABI " << landlock_version;
  }

  ScopedMinijail j(minijail_new());
  SetupLandlockTestingNamespaces(j.get());
  minijail_add_fs_restriction_rx(j.get(), "/");
  // If LANDLOCK_ACCESS_FS_REFER isn’t part of the access rights handled by
  // minijail, none of the access rights in this call will be added.
  minijail_add_fs_restriction_access_rights(
      j.get(), "/tmp", ACCESS_FS_ROUGHLY_FULL_WRITE | LANDLOCK_ACCESS_FS_REFER);

  argv[0] = const_cast<char*>(kShellPath);
  argv[1] = "-c";
  argv[2] = "exec echo 'bar' > /tmp/baz";
  argv[3] = NULL;

  EXPECT_EQ(0, minijail_run_no_preload(j.get(), argv[0], argv));
  EXPECT_EQ(0, minijail_wait(j.get()));
}

// Tests that LANDLOCK_ACCESS_FS_REFER is NOT supported when the kernel only
// supports Landlock version ABI < 2 (ABI=1 was introduced in Linux 5.13).
TEST_F(LandlockTest, test_refer_not_supported) {
  char* argv[4];
  if (!run_landlock_tests_)
    GTEST_SKIP();
  const int landlock_version =
      landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
  if (landlock_version >= LANDLOCK_ABI_FS_REFER_SUPPORTED) {
    GTEST_SKIP() << "Test requires Landlock ABI < "
                 << LANDLOCK_ABI_FS_REFER_SUPPORTED
                 << ", but system supports ABI " << landlock_version;
  }

  ScopedMinijail j(minijail_new());
  std::string link_name = std::tmpnam(NULL);
  std::string link_cmd = "exec /bin/ln -s /var " + link_name;
  SetupLandlockTestingNamespaces(j.get());
  minijail_add_fs_restriction_rx(j.get(), "/");
  // This call shouldn't succeed, since we're adding an access right
  // that doesn't have kernel support.
  minijail_add_fs_restriction_access_rights(
      j.get(), "/tmp", ACCESS_FS_ROUGHLY_FULL_WRITE | LANDLOCK_ACCESS_FS_REFER);

  argv[0] = const_cast<char*>(kShellPath);
  argv[1] = "-c";
  argv[2] = "exec echo 'bar' > /tmp/baz";
  argv[3] = NULL;

  EXPECT_EQ(0, minijail_run_no_preload(j.get(), argv[0], argv));
  EXPECT_NE(0, minijail_wait(j.get()));
}

// Landlock version ABI=3 (Truncate, introduced in Linux 6.2)
// - Default behavior (no restriction)
TEST_F(LandlockTest, test_truncate_default) {
  char* argv[4];
  if (!run_landlock_tests_)
    GTEST_SKIP();

  TemporaryDir dir;
  ASSERT_TRUE(dir.is_valid());
  std::string file_path = dir.path + "/test_file";

  FILE* f = fopen(file_path.c_str(), "w");
  ASSERT_NE(f, nullptr);
  fprintf(f, "hello");
  fclose(f);

  ScopedMinijail j(minijail_new());
  SetupLandlockTestingNamespaces(j.get());
  minijail_add_fs_restriction_rx(j.get(), "/");
  minijail_add_fs_restriction_rw(j.get(), dir.path.c_str());

  std::string cmd = "exec echo -n > " + file_path;
  argv[0] = const_cast<char*>(kShellPath);
  argv[1] = "-c";
  argv[2] = const_cast<char*>(cmd.c_str());
  argv[3] = NULL;

  EXPECT_EQ(0, minijail_run_no_preload(j.get(), argv[0], argv));
  EXPECT_EQ(0, minijail_wait(j.get()));

  struct stat st;
  EXPECT_EQ(stat(file_path.c_str(), &st), 0);
  EXPECT_EQ(st.st_size, 0);
}

// Landlock version ABI=3 (Truncate, introduced in Linux 6.2)
// - Restricted behavior (opt-in)
TEST_F(LandlockTest, test_truncate_restricted) {
  char* argv[4];
  if (!run_landlock_tests_)
    GTEST_SKIP();

  const int landlock_version =
      landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
  if (landlock_version < LANDLOCK_ABI_FS_TRUNCATE_SUPPORTED) {
    GTEST_SKIP() << "Test requires Landlock ABI "
                 << LANDLOCK_ABI_FS_TRUNCATE_SUPPORTED
                 << ", but system only supports ABI " << landlock_version;
  }

  TemporaryDir dir;
  ASSERT_TRUE(dir.is_valid());
  std::string file_path = dir.path + "/test_file";

  FILE* f = fopen(file_path.c_str(), "w");
  ASSERT_NE(f, nullptr);
  fprintf(f, "hello");
  fclose(f);

  ScopedMinijail j(minijail_new());
  minijail_set_landlock_abi(j.get(), LANDLOCK_ABI_FS_TRUNCATE_SUPPORTED);
  SetupLandlockTestingNamespaces(j.get());
  minijail_add_fs_restriction_rx(j.get(), "/");
  minijail_add_fs_restriction_access_rights(
      j.get(), dir.path.c_str(),
      ACCESS_FS_ROUGHLY_READ | ACCESS_FS_ROUGHLY_BASIC_WRITE);

  std::string cmd = "exec echo -n > " + file_path;
  argv[0] = const_cast<char*>(kShellPath);
  argv[1] = "-c";
  argv[2] = const_cast<char*>(cmd.c_str());
  argv[3] = NULL;

  EXPECT_EQ(0, minijail_run_no_preload(j.get(), argv[0], argv));
  EXPECT_NE(0, minijail_wait(j.get()));

  struct stat st;
  EXPECT_EQ(stat(file_path.c_str(), &st), 0);
  EXPECT_EQ(st.st_size, 5);
}

// Landlock version ABI=3 (Truncate, introduced in Linux 6.2)
// - Allowed behavior (opt-in + explicitly allowed)
TEST_F(LandlockTest, test_truncate_allowed) {
  char* argv[4];
  if (!run_landlock_tests_)
    GTEST_SKIP();

  const int landlock_version =
      landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
  if (landlock_version < LANDLOCK_ABI_FS_TRUNCATE_SUPPORTED) {
    GTEST_SKIP() << "Test requires Landlock ABI "
                 << LANDLOCK_ABI_FS_TRUNCATE_SUPPORTED
                 << ", but system only supports ABI " << landlock_version;
  }

  TemporaryDir dir;
  ASSERT_TRUE(dir.is_valid());
  std::string file_path = dir.path + "/test_file";

  FILE* f = fopen(file_path.c_str(), "w");
  ASSERT_NE(f, nullptr);
  fprintf(f, "hello");
  fclose(f);

  ScopedMinijail j(minijail_new());
  minijail_set_landlock_abi(j.get(), LANDLOCK_ABI_FS_TRUNCATE_SUPPORTED);
  SetupLandlockTestingNamespaces(j.get());
  minijail_add_fs_restriction_rx(j.get(), "/");
  minijail_add_fs_restriction_access_rights(
      j.get(), dir.path.c_str(),
      ACCESS_FS_ROUGHLY_READ | ACCESS_FS_ROUGHLY_BASIC_WRITE |
          LANDLOCK_ACCESS_FS_TRUNCATE);

  std::string cmd = "exec echo -n > " + file_path;
  argv[0] = const_cast<char*>(kShellPath);
  argv[1] = "-c";
  argv[2] = const_cast<char*>(cmd.c_str());
  argv[3] = NULL;

  EXPECT_EQ(0, minijail_run_no_preload(j.get(), argv[0], argv));
  EXPECT_EQ(0, minijail_wait(j.get()));

  struct stat st;
  EXPECT_EQ(stat(file_path.c_str(), &st), 0);
  EXPECT_EQ(st.st_size, 0);
}

// Landlock version ABI=5 (Ioctl, introduced in Linux 6.10)
// - Default behavior (no restriction)
TEST_F(LandlockTest, test_ioctl_default) {
  if (!run_landlock_tests_)
    GTEST_SKIP();

  ScopedMinijail j(minijail_new());
  SetupLandlockTestingNamespaces(j.get());
  minijail_add_fs_restriction_rx(j.get(), "/");
  minijail_add_fs_restriction_ro(j.get(), "/dev/zero");

  EXPECT_EQ(0, RunIoctlTestProcess(j.get()));
}

// Landlock version ABI=5 (Ioctl, introduced in Linux 6.10)
// - Restricted behavior (opt-in)
TEST_F(LandlockTest, test_ioctl_restricted) {
  if (!run_landlock_tests_)
    GTEST_SKIP();

  const int landlock_version =
      landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
  if (landlock_version < LANDLOCK_ABI_FS_IOCTL_DEV_SUPPORTED) {
    GTEST_SKIP() << "Test requires Landlock ABI "
                 << LANDLOCK_ABI_FS_IOCTL_DEV_SUPPORTED
                 << ", but system only supports ABI " << landlock_version;
  }

  ScopedMinijail j(minijail_new());
  minijail_set_landlock_abi(j.get(), LANDLOCK_ABI_FS_IOCTL_DEV_SUPPORTED);
  SetupLandlockTestingNamespaces(j.get());
  minijail_add_fs_restriction_rx(j.get(), "/");
  minijail_add_fs_restriction_ro(j.get(), "/dev/zero");

  EXPECT_EQ(200 + EACCES, RunIoctlTestProcess(j.get()));
}

// Landlock version ABI=5 (Ioctl, introduced in Linux 6.10)
// - Allowed behavior (opt-in + explicitly allowed)
TEST_F(LandlockTest, test_ioctl_allowed) {
  if (!run_landlock_tests_)
    GTEST_SKIP();

  const int landlock_version =
      landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
  if (landlock_version < LANDLOCK_ABI_FS_IOCTL_DEV_SUPPORTED) {
    GTEST_SKIP() << "Test requires Landlock ABI "
                 << LANDLOCK_ABI_FS_IOCTL_DEV_SUPPORTED
                 << ", but system only supports ABI " << landlock_version;
  }

  ScopedMinijail j(minijail_new());
  minijail_set_landlock_abi(j.get(), LANDLOCK_ABI_FS_IOCTL_DEV_SUPPORTED);
  SetupLandlockTestingNamespaces(j.get());
  minijail_add_fs_restriction_rx(j.get(), "/");
  minijail_add_fs_restriction_access_rights(
      j.get(), "/dev/zero",
      LANDLOCK_ACCESS_FS_IOCTL_DEV);

  EXPECT_EQ(0, RunIoctlTestProcess(j.get()));
}

void TestCreateSession(bool create_session) {
  int status;
  int pipe_fds[2];
  pid_t child_pid;
  pid_t parent_sid = getsid(0);
  ssize_t pid_size = sizeof(pid_t);

  ScopedMinijail j(minijail_new());
  // stdin/stdout/stderr might be attached to TTYs. Close them to avoid creating
  // a new session because of that.
  minijail_close_open_fds(j.get());

  if (create_session)
    minijail_create_session(j.get());

  ASSERT_EQ(pipe(pipe_fds), 0);
  minijail_preserve_fd(j.get(), pipe_fds[0], pipe_fds[0]);

  child_pid = minijail_fork(j.get());
  ASSERT_GE(child_pid, 0);
  if (child_pid == 0) {
    pid_t sid_in_parent;
    ASSERT_EQ(read(pipe_fds[0], &sid_in_parent, pid_size), pid_size);
    if (create_session)
      ASSERT_NE(sid_in_parent, getsid(0));
    else
      ASSERT_EQ(sid_in_parent, getsid(0));
    exit(0);
  }

  EXPECT_EQ(write(pipe_fds[1], &parent_sid, pid_size), pid_size);
  waitpid(child_pid, &status, 0);
  ASSERT_TRUE(WIFEXITED(status));
  EXPECT_EQ(WEXITSTATUS(status), 0);
}

TEST(Test, default_no_new_session) {
  TestCreateSession(/*create_session=*/false);
}

TEST(Test, create_new_session) {
  TestCreateSession(/*create_session=*/true);
}

TEST(Test, syscall_name_altsyscall) {
  ScopedMinijail j(minijail_new());

  // Use a placeholder since we don't need a valid table (yet).
  minijail_use_alt_syscall(j.get(), "placeholder");

  EXPECT_EQ(std::string(minijail_syscall_name(j.get(), 1)),
            std::string(kAltSyscallNamePlaceholder));
}

TEST(Test, syscall_name) {
  // With jail; Success.
  ScopedMinijail j(minijail_new());
  EXPECT_STREQ(minijail_syscall_name(j.get(), SYS_read), "read");

  // Without jail; Success.
  EXPECT_STREQ(minijail_syscall_name(nullptr, SYS_read), "read");

  // With jail; Null.
  EXPECT_EQ(minijail_syscall_name(j.get(), -1), nullptr);

  // Without jail; Null.
  EXPECT_EQ(minijail_syscall_name(nullptr, -1), nullptr);
}
