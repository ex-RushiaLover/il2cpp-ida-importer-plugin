#pragma once

#include <cstdint>
#include <string_view>
#include <vector>

// Minimal parser for the C declarations Il2CppInspector emits in il2cpp.json, e.g.
//   "struct String * Locale_GetText(void * __this, struct String * msg, MethodInfo * method)"
// It only accepts the simple shape [const] [struct|enum|union] Name [*...] [name] and
// reports failure for anything else, so callers can fall back to IDA's C parser.

namespace il2cpp
{

enum class type_tag_t : uint8_t
{
  none,
  struct_,
  enum_,
  union_,
};

struct type_ref_t
{
  std::string_view base;
  type_tag_t tag = type_tag_t::none;
  bool is_const = false;
  uint8_t ptr_depth = 0;
};

struct param_t
{
  type_ref_t type;
  std::string_view name;
};

struct signature_t
{
  type_ref_t ret;
  std::string_view name;
  std::vector<param_t> params; // reused between parses to avoid allocations
};

/// Parse a function prototype ("ret name(type arg, ...)"). No trailing ';'.
bool parse_signature(std::string_view text, signature_t *out);

/// Parse an abstract type such as "struct Foo__Class *" (no declarator name).
bool parse_type(std::string_view text, type_ref_t *out);

} // namespace il2cpp
