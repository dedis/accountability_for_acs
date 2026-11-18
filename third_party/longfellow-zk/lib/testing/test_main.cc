// Copyright 2024 Google LLC.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// main() for running both tests and benchmarks in the same
// file.
//
// The behavior is as follows:
//
//   foo_test
//       Run tests but not benchmarks
//
//   foo_test --benchmark_filter=all
//       Run benchmarks but not tests
//
#include <benchmark/benchmark.h>
#include <gtest/gtest.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>

#if defined(__APPLE__)
#include <TargetConditionals.h>
#include <mach/mach.h>
#endif

// Writes the peak memory of this process (bytes) to $PQ_PEAK_OUT, if set (not
// upstream): on a phone no other process can measure it. The peak memory
// footprint on Apple systems, the maximum resident set size elsewhere.
// Returns false on error.
static bool WritePeak() {
  const char *path = getenv("PQ_PEAK_OUT");
  if (path == nullptr) return true;
#if defined(__APPLE__)
  task_vm_info_data_t info;
  mach_msg_type_number_t n = TASK_VM_INFO_COUNT;
  if (task_info(mach_task_self(), TASK_VM_INFO,
                reinterpret_cast<task_info_t>(&info), &n) != KERN_SUCCESS ||
      n < TASK_VM_INFO_REV3_COUNT) {
    return false;
  }
  const long long peak = info.ledger_phys_footprint_peak;
#else
  struct rusage usage;
  if (getrusage(RUSAGE_SELF, &usage) != 0) return false;
  const long long peak = static_cast<long long>(usage.ru_maxrss) * 1024;  // KiB
#endif
  FILE *f = fopen(path, "w");
  if (f == nullptr) return false;
  const bool written = fprintf(f, "%lld\n", peak) > 0;
  return fclose(f) == 0 && written;
}

#if defined(__APPLE__) && TARGET_OS_IOS
// On iOS, main() is in ios_app.m (not upstream).
extern "C" int ProofsAppMain(int argc, char **argv) {
#else
int main(int argc, char **argv) {
#endif
  ::testing::InitGoogleTest(&argc, argv);
    
  // Hack: run benchmarks only if --benchmark_filter is
  // specified explicitly.

  // By default, the benchmark filter is set to *, which runs all
  // benchmarks.  We don't want to run benchmarks when testing.  In
  // recent versions of libbenchmark, one can call
  // GetBenchmarkFilter(), but older versions don't support it.
  // Check for anything that starts with --bench.
  bool bench = (argc > 1) && !strncmp(argv[1], "--bench", 7);

  if (bench) {
    // By default run no benchmarks
    benchmark::Initialize(&argc, argv);
    // Fails if the filter matches no benchmark.
    const size_t ran = benchmark::RunSpecifiedBenchmarks();
    return ran == 0 || !WritePeak();
  }

  return RUN_ALL_TESTS();
}
