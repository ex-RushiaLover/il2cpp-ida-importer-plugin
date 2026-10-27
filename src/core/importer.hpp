#pragma once

#include <cstddef>
#include <string>
#include <vector>

namespace il2cpp
{

enum class header_parser_t
{
  none,   // don't import il2cpp.h (types must already be in the database)
  clang,  // IDAClang, like the reference script on IDA >= 7.7
  legacy, // IDA's built-in C parser
};

enum class folder_mode_t
{
  none,   // don't group functions into folders
  bulk,   // group functions into folders named after their "group"
};

struct options_t
{
  std::string json_path;
  std::string header_path;
  header_parser_t header_parser = header_parser_t::clang;
  folder_mode_t folders = folder_mode_t::bulk;
  bool folders_first = true;       // move functions into folders before naming/typing them
  bool fake_string_segment = true; // the reference IDA backend always uses it
  bool types_only = false;         // stop after importing il2cpp.h
  // Store function prototypes directly (set_tinfo + definite flag) instead of apply_tinfo,
  // which also rebuilds each function's frame and gets slower with every function typed.
  bool fast_function_types = true;
  size_t validate_types_every = 0; // cross-check every Nth fast-built type with IDA's parser
  size_t max_items_per_step = 0;   // testing aid: truncate each JSON section (0 = no limit)
  unsigned ops_mask = ~0u;         // testing aid: OP_* bits to perform (profiling)
  std::string error_log_path;      // write every failed operation here (empty = off)
};

enum : unsigned
{
  OP_NAME    = 1 << 0,
  OP_TYPE    = 1 << 1,
  OP_COMMENT = 1 << 2,
};

/// Progress sink. Implementations must keep tick() cheap; it is called per item.
class progress_t
{
public:
  virtual ~progress_t() = default;
  /// A new step begins. `total` is 0 when unknown.
  virtual void step(const char *name, size_t total) = 0;
  /// `done` items of the current step are complete. Return false to cancel.
  virtual bool update(size_t done) = 0;
};

struct step_timing_t
{
  std::string name;
  double seconds;
  size_t items;
};

struct result_t
{
  bool cancelled = false;
  std::string error;
  std::vector<step_timing_t> timings;
  double total_seconds = 0;
  size_t failures = 0; // operations recorded in the error log
};

/// Apply il2cpp.json (+ il2cpp.h) to the current database. Must run on IDA's main thread.
bool run_import(const options_t &opts, progress_t &progress, result_t *result);

} // namespace il2cpp
