#pragma once

#include <cstddef>
#include <string>
#include <string_view>
#include <unordered_map>

#include <pro.h>
#include <typeinf.hpp>

#include "core/signature.hpp"

namespace il2cpp
{

// Builds tinfo_t objects for the declarations found in il2cpp.json.
//
// IDA's C parser is expensive to invoke (each call sets up a full parsing context
// against the database til), and the reference script calls it once per method:
// over a million times for large games. Here the regular declarations are parsed by
// a tiny hand-written parser and the tinfo_t is assembled directly, with named types
// resolved once and cached. Anything the fast path does not understand goes to IDA's
// parser, and validation mode cross-checks the fast path against it.
class type_builder_t
{
public:
  struct stats_t
  {
    size_t fast = 0;            // built without IDA's parser
    size_t fallback = 0;        // built with IDA's parser
    size_t failed = 0;          // neither worked
    size_t validated = 0;       // fast results compared against IDA's parser
    size_t mismatches = 0;      // ... that differed
  };

  explicit type_builder_t(til_t *til);

  /// Learn how IDA's parser shapes prototypes (calling convention etc.) in this database.
  void calibrate();

  /// Compare every Nth fast-path result against IDA's parser (0 = off).
  void set_validation(size_t every_nth) { validate_every_ = every_nth; }

  /// Build a function type from "ret name(args)".
  bool build_function(std::string_view decl, tinfo_t *out);

  /// Build a data type from "struct Foo *" (no declarator). Results are cached.
  bool build_data_type(std::string_view decl, tinfo_t *out);

  /// Parse a declaration with IDA's parser, like the reference script (PT_RAWARGS).
  bool parse_with_ida(std::string_view decl, tinfo_t *out);

  const stats_t &stats() const { return stats_; }

private:
  struct sv_hash
  {
    using is_transparent = void;
    size_t operator()(std::string_view s) const noexcept { return std::hash<std::string_view>{}(s); }
  };
  using cache_t = std::unordered_map<std::string, tinfo_t, sv_hash, std::equal_to<>>;

  bool resolve(const type_ref_t &ref, tinfo_t *out);
  bool resolve_base(type_tag_t tag, std::string_view name, tinfo_t *out);
  bool fast_function(std::string_view decl, tinfo_t *out);
  void validate(std::string_view decl, const tinfo_t &fast, bool is_func);

  til_t *til_;
  cache_t base_cache_[4]; // per type_tag_t
  cache_t data_cache_;
  signature_t sig_;
  func_type_data_t ftd_;
  qstring buf_;
  callcnv_t cc_ = CM_CC_UNKNOWN;
  int func_flags_ = 0;
  bool calibrated_ = false;
  size_t validate_every_ = 0;
  size_t counter_ = 0;
  stats_t stats_;
};

} // namespace il2cpp
