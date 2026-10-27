#include "core/importer.hpp"

#include <algorithm>
#include <chrono>
#include <string_view>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <map>

#include <pro.h>
#include <ida.hpp>
#include <idp.hpp>
#include <auto.hpp>
#include <bytes.hpp>
#include <dirtree.hpp>
#include <funcs.hpp>
#include <kernwin.hpp>
#include <name.hpp>
#include <nalt.hpp>
#include <segment.hpp>
#include <srclang.hpp>
#include <typeinf.hpp>
#include <ua.hpp>
#include <xref.hpp>

#include "core/metadata.hpp"
#include "core/type_builder.hpp"

namespace il2cpp
{

namespace
{

using clock_t_ = std::chrono::steady_clock;

struct cancelled_t {};

// Bounded NUL-terminated copy of a string_view, reused to avoid allocations.
class cstr_t
{
public:
  const char *operator()(std::string_view s)
  {
    buf_.resize(s.size() + 1);
    memcpy(buf_.begin(), s.data(), s.size());
    buf_[s.size()] = '\0';
    return buf_.begin();
  }

private:
  qvector<char> buf_;
};

//--------------------------------------------------------------------------
// Tab-separated log of every failed operation: category, address, item, detail.
class error_log_t
{
public:
  ~error_log_t()
  {
    if ( fp_ != nullptr )
      qfclose(fp_);
  }

  bool open(const std::string &path)
  {
    if ( path.empty() )
      return true;
    fp_ = qfopen(path.c_str(), "w");
    if ( fp_ != nullptr )
      qfprintf(fp_, "# category\taddress\titem\tdetail\n");
    return fp_ != nullptr;
  }

  void add(const char *category, ea_t ea, std::string_view item, const char *detail = "")
  {
    ++counts_[category];
    if ( fp_ == nullptr )
      return;
    if ( ea == BADADDR )
      qfprintf(fp_, "%s\t-\t", category);
    else
      qfprintf(fp_, "%s\t0x%" FMT_EA "X\t", category, ea);
    // Keep one record per line even if the item itself contains newlines or tabs.
    for ( char c : item )
      qfputc(c == '\n' || c == '\r' || c == '\t' ? ' ' : c, fp_);
    qfprintf(fp_, "\t%s\n", detail);
  }

  size_t total() const
  {
    size_t n = 0;
    for ( const auto &[cat, c] : counts_ )
      n += c;
    return n;
  }

  void summarize() const
  {
    if ( counts_.empty() )
      return;
    msg("[il2cpp] failures:");
    for ( const auto &[cat, n] : counts_ )
      msg(" %s=%zu", cat.c_str(), n);
    msg("\n");
  }

private:
  FILE *fp_ = nullptr;
  std::map<std::string, size_t> counts_;
};

//--------------------------------------------------------------------------
// Collects the lines IDA prints while active. IDAClang reports header errors only
// through msg(), so this is how they reach the error log.
class msg_capture_t : public event_listener_t
{
public:
  msg_capture_t() { hook_event_listener(HT_UI, this, nullptr, 0); }
  ~msg_capture_t() override { unhook_event_listener(HT_UI, this); }

  ssize_t idaapi on_event(ssize_t code, va_list va) override
  {
    if ( code == ui_msg )
    {
      const char *format = va_arg(va, const char *);
      // va_list is an array type on some ABIs; it is passed through as its decayed form.
      // Copy it: the original is consumed again by IDA's own printer after us.
      using va_ptr_t = std::decay_t<va_list>;
      va_ptr_t args = va_arg(va, va_ptr_t);
      va_list copy;
      va_copy(copy, args);
      qstring text;
      text.vsprnt(format, copy);
      va_end(copy);
      pending_.append(text);
      size_t nl;
      while ( (nl = pending_.find('\n')) != qstring::npos )
      {
        lines_.push_back(pending_.substr(0, nl));
        pending_.remove(0, nl + 1);
      }
    }
    return 0;
  }

  const qstrvec_t &lines()
  {
    if ( !pending_.empty() )
    {
      lines_.push_back(pending_);
      pending_.qclear();
    }
    return lines_;
  }

private:
  qstring pending_;
  qstrvec_t lines_;
};

//--------------------------------------------------------------------------
class step_runner_t
{
public:
  step_runner_t(progress_t &p, result_t &r) : progress_(p), result_(r), start_(clock_t_::now()) {}

  void begin(const char *name, size_t total)
  {
    finish();
    msg("[il2cpp] %s\n", name);
    progress_.step(name, total);
    name_ = name;
    items_ = total;
    step_start_ = clock_t_::now();
    active_ = true;
  }

  // Called per item; only consults the UI every 1024 items.
  void tick(size_t done)
  {
    if ( (done & 1023) == 0 && !progress_.update(done) )
      throw cancelled_t();
  }

  void finish()
  {
    if ( !active_ )
      return;
    double s = seconds_since(step_start_);
    result_.timings.push_back({name_, s, items_});
    msg("[il2cpp]   done in %.2fs\n", s);
    active_ = false;
  }

  double total() const { return seconds_since(start_); }

private:
  static double seconds_since(clock_t_::time_point t)
  {
    return std::chrono::duration<double>(clock_t_::now() - t).count();
  }

  progress_t &progress_;
  result_t &result_;
  clock_t_::time_point start_;
  clock_t_::time_point step_start_;
  std::string name_;
  size_t items_ = 0;
  bool active_ = false;
};

//--------------------------------------------------------------------------
// The equivalent of the reference script's IDADisassemblerInterface + ScriptContext.
class importer_t
{
public:
  importer_t(const options_t &opts, progress_t &progress, result_t &result)
    : opts_(opts), result_(result), steps_(progress, result), types_(get_idati())
  {
    types_.set_validation(opts.validate_types_every);
  }

  bool run();

private:
  // --- backend (IDA.py) ----------------------------------------------------
  void on_start();
  void on_finish();
  void import_header();
  void define_function(ea_t ea, ea_t end);
  void set_type(ea_t ea, const tinfo_t &tif, std::string_view what);
  void set_data_type(ea_t ea, std::string_view type);
  void set_function_type(ea_t ea, std::string_view signature);
  void set_name(ea_t ea, std::string_view name);
  void set_data_comment(ea_t ea, std::string_view cmt);
  bool set_function_comment(ea_t ea, std::string_view cmt);
  void define_data_array(ea_t ea, std::string_view type, uint64 count);
  ea_t create_fake_segment(const char *name, asize_t size);

  // --- driver (shared_base.py) ---------------------------------------------
  void process_function_boundaries();
  void index_function_entries();
  void process_il_methods(const std::vector<method_t> &v, const char *step, size_t &index);
  void process_cpp_functions(const std::vector<cpp_function_t> &v, const char *step, size_t &index, bool show_progress);
  void process_string_literals();
  void process_typed_data(const std::vector<typed_data_t> &v, const char *step, const char *fixed_type);
  void process_method_infos();
  void process_field_values(const std::vector<field_value_t> &v, const char *step);
  void process_arrays();
  void process_folders();
  void move_root_functions_to_folders(dirtree_t *dt);
  void truncate_sections(size_t n);
  void write_pointers(std::vector<std::pair<ea_t, ea_t>> &slots);

  const options_t &opts_;
  result_t &result_;
  step_runner_t steps_;
  error_log_t errors_;
  type_builder_t types_;
  metadata_t md_;
  cstr_t cstr_, cstr2_;

  uint64 saved_genflags_ = 0;
  bool started_ = false;
  bool skip_function_creation_ = false;
  size_t funcs_created_by_type_ = 0;
  bool is_32bit_ = false;

  // Function-defining entries can hit the same address many times (shared generic code).
  // Only the last write of each kind survives in the reference script, so earlier ones are
  // skipped. Indices are global across all function steps, in processing order.
  struct last_write_t { uint32 any; uint32 il; };
  std::unordered_map<ea_t, last_write_t> last_write_;
  std::unordered_map<ea_t, std::string_view> func_group_; // final group per function
  std::unordered_set<std::string_view> dir_made_;          // folders that exist
};

//--------------------------------------------------------------------------
void importer_t::on_start()
{
  // Disable auto-analysis while we work.
  saved_genflags_ = inf_get_genflags();
  inf_set_genflags(saved_genflags_ & ~INFFL_AUTO);
  started_ = true;

  // Unload type libraries known to cause issues.
  static const char *const os_tils[] = {"gnulnx_x86", "gnulnx_x64", "gnulnx_arm", "gnulnx_arm64"};
  for ( const char *lib : os_tils )
    del_til(lib);
  static const char *const sdk_tils[] = {"mssdk64", "mssdk"};
  static const char *const sdk_versions[] = {"2000", "nt", "vista", "win10", "win7", "win8", "win81", "ws03", "xp"};
  for ( const char *base : sdk_tils )
  {
    for ( const char *ver : sdk_versions )
    {
      qstring lib;
      lib.sprnt("%s_%s", base, ver);
      del_til(lib.c_str());
    }
  }

  // GCC 3.x name mangling, display demangled names.
  inf_set_demnames(DEMNAM_GCC3 | DEMNAM_NAME);

  // Skip function creation for PE files with .pdata: functions are already defined, and
  // re-creating them is very slow.
  skip_function_creation_ = get_segm_by_name(".pdata") != nullptr;
  if ( skip_function_creation_ )
    msg("[il2cpp] .pdata section found, skipping function boundaries\n");

  is_32bit_ = inf_is_32bit_exactly();
}

void importer_t::on_finish()
{
  if ( started_ )
    inf_set_genflags(saved_genflags_);
  started_ = false;
}

//--------------------------------------------------------------------------
void importer_t::import_header()
{
  if ( opts_.header_parser == header_parser_t::none || opts_.header_path.empty() )
    return;

  steps_.begin("Processing Types", 0);
  const char *path = opts_.header_path.c_str();
  int errors = -1;
  msg_capture_t capture;
  if ( opts_.header_parser == header_parser_t::clang )
  {
    // -target is required for IDA 8.3+.
    if ( set_parser_argv("clang", "-target x86_64-pc-linux -x c++ -D_IDACLANG_=1") == 0 )
      errors = parse_decls_with_parser("clang", nullptr, path, true);
    if ( errors < 0 )
      msg("[il2cpp] IDAClang is not available, falling back to the built-in parser\n");
  }
  if ( errors < 0 )
  {
    qstring macros;
    get_c_macros(&macros);
    qstring with_ida = macros;
    with_ida.append(";_IDA_=1");
    set_c_macros(with_ida.c_str());
    errors = parse_decls(nullptr, path, msg, HTI_FIL);
    set_c_macros(macros.c_str());
  }
  for ( const qstring &line : capture.lines() )
    if ( strstr(line.c_str(), "error") != nullptr || strstr(line.c_str(), "warning") != nullptr )
      errors_.add("header", BADADDR, std::string_view(line.c_str(), line.length()));
  if ( errors > 0 )
    msg("[il2cpp] %d error(s) while parsing %s\n", errors, path);
}

//--------------------------------------------------------------------------
void importer_t::define_function(ea_t ea, ea_t end)
{
  if ( skip_function_creation_ )
    return;
  // Undefine enough bytes for the first instruction, then create it.
  del_items(ea, DELIT_SIMPLE, 12);
  create_insn(ea);
  if ( !add_func(ea, end) )
  {
    errors_.add("add_func", ea, "", end != BADADDR ? "failed to create function" : "failed to create function (unknown end)");
    if ( end != BADADDR )
      msg("failed to mark function %" FMT_EA "X-%" FMT_EA "X as function\n", ea, end);
    else
      msg("failed to mark function %" FMT_EA "X-??? as function\n", ea);
  }
}

void importer_t::set_type(ea_t ea, const tinfo_t &tif, std::string_view what)
{
  if ( (opts_.ops_mask & OP_TYPE) == 0 )
    return;
  if ( !apply_tinfo(ea, tif, TINFO_DEFINITE) )
  {
    errors_.add("apply_type", ea, what, "apply_tinfo failed");
    msg("set_type(0x%" FMT_EA "X, %.*s;); failed!\n", ea, int(what.size()), what.data());
  }
}

void importer_t::set_data_type(ea_t ea, std::string_view type)
{
  tinfo_t tif;
  if ( !types_.build_data_type(type, &tif) )
  {
    errors_.add("parse_type", ea, type, "IDA could not parse the type");
    msg("Failed to create type %.*s;.\n", int(type.size()), type.data());
    return;
  }
  set_type(ea, tif, type);
}

void importer_t::set_function_type(ea_t ea, std::string_view signature)
{
  tinfo_t tif;
  if ( !types_.build_function(signature, &tif) )
  {
    errors_.add("parse_signature", ea, signature, "IDA could not parse the signature");
    msg("Failed to create type %.*s;.\n", int(signature.size()), signature.data());
    return;
  }
  if ( opts_.fast_function_types && (opts_.ops_mask & OP_TYPE) != 0 )
  {
    func_t *pfn = get_func(ea);
    if ( pfn != nullptr && pfn->start_ea == ea )
    {
      if ( set_tinfo(ea, &tif) )
        set_userti(ea);
      else
        errors_.add("apply_type", ea, signature, "set_tinfo failed");
      return;
    }
    // No function here yet: apply_tinfo creates it, as in the reference script.
    ++funcs_created_by_type_;
  }
  set_type(ea, tif, signature);
}

void importer_t::set_name(ea_t ea, std::string_view name)
{
  if ( (opts_.ops_mask & OP_NAME) == 0 )
    return;
  if ( !::set_name(ea, cstr_(name), SN_NOWARN | SN_NOCHECK | SN_FORCE) )
  {
    qstring cur;
    get_name(&cur, ea);
    qstring detail;
    detail.sprnt("set_name failed (current name: %s, flags: %llx)", cur.empty() ? "<none>" : cur.c_str(), uint64(get_flags(ea)));
    errors_.add("set_name", ea, name, detail.c_str());
  }
}

void importer_t::set_data_comment(ea_t ea, std::string_view cmt)
{
  if ( (opts_.ops_mask & OP_COMMENT) == 0 )
    return;
  set_cmt(ea, cstr2_(cmt), false);
}

bool importer_t::set_function_comment(ea_t ea, std::string_view cmt)
{
  if ( (opts_.ops_mask & OP_COMMENT) == 0 )
    return true;
  func_t *pfn = get_func(ea);
  if ( pfn == nullptr )
    return false;
  if ( !set_func_cmt(pfn, cstr2_(cmt), true) )
    errors_.add("comment", ea, cmt, "set_func_cmt failed");
  return true;
}

void importer_t::define_data_array(ea_t ea, std::string_view type, uint64 count)
{
  set_data_type(ea, type);

  flags64_t flags = get_flags(ea);
  asize_t entry_size;
  tid_t tid;
  if ( is_struct(flags) )
  {
    opinfo_t oi;
    get_opinfo(&oi, ea, 0, flags);
    entry_size = get_data_elsize(ea, flags, &oi);
    tid = oi.tid;
  }
  else
  {
    entry_size = get_item_size(ea);
    tid = BADADDR;
  }
  // The reference script extends the item over the whole range, which deletes every name
  // inside it -- for g_MetadataUsageTable_* that wipes all TypeInfo/MethodInfo names just
  // applied. Keep those items and only type/name the head when the range is occupied.
  ea_t end = ea + count * entry_size;
  ea_t inner = next_that(ea, end, [](flags64_t f, void *) { return is_head(f) || has_any_name(f); }, nullptr);
  if ( inner != BADADDR )
  {
    qstring detail;
    detail.sprnt("range overlaps defined items (first at 0x%" FMT_EA "X); array not extended", inner);
    errors_.add("array_skipped", ea, type, detail.c_str());
    return;
  }
  create_data(ea, flags, count * entry_size, tid);
}

ea_t importer_t::create_fake_segment(const char *name, asize_t size)
{
  ea_t start = inf_get_max_ea();
  ea_t end = start + size;
  add_segm(0, start, end, name, "DATA");
  segment_t *seg = getseg(start);
  if ( seg != nullptr )
  {
    seg->bitness = is_32bit_ ? 1 : 2;
    seg->perm = SEGPERM_READ;
    seg->update();
  }
  return start;
}

//--------------------------------------------------------------------------
void importer_t::process_function_boundaries()
{
  std::vector<addr_t> &addrs = md_.function_addresses;
  std::sort(addrs.begin(), addrs.end());
  size_t count = addrs.size();

  steps_.begin("Processing function boundaries", count);
  if ( skip_function_creation_ )
    return;
  for ( size_t i = 0; i < count; ++i )
  {
    steps_.tick(i);
    ea_t start = ea_t(addrs[i]);
    if ( start == 0 )
      continue;
    ea_t end = i + 1 != count ? ea_t(addrs[i + 1]) : BADADDR;
    define_function(start, end);
  }
}

//--------------------------------------------------------------------------
void importer_t::index_function_entries()
{
  // Global processing order of function-defining entries, matching process_metadata().
  size_t total = md_.method_definitions.size() + md_.constructed_generic_methods.size()
               + md_.custom_attributes_generators.size() + md_.method_invokers.size()
               + md_.function_metadata.size() + md_.apis.size();
  last_write_.reserve(total);
  uint32 index = 0;
  auto add_il = [&](const std::vector<method_t> &v)
  {
    for ( const method_t &m : v )
    {
      last_write_t &lw = last_write_.try_emplace(ea_t(m.ea), last_write_t{UINT32_MAX, UINT32_MAX}).first->second;
      lw.any = index;
      lw.il = index;
      ++index;
      if ( opts_.folders != folder_mode_t::none )
        func_group_[ea_t(m.ea)] = m.group; // the last IL entry for an address wins
    }
  };
  auto add_cpp = [&](const std::vector<cpp_function_t> &v)
  {
    for ( const cpp_function_t &f : v )
    {
      last_write_t &lw = last_write_.try_emplace(ea_t(f.ea), last_write_t{UINT32_MAX, UINT32_MAX}).first->second;
      lw.any = index++;
    }
  };
  add_il(md_.method_definitions);
  add_il(md_.constructed_generic_methods);
  add_cpp(md_.custom_attributes_generators);
  add_cpp(md_.method_invokers);
  add_cpp(md_.function_metadata);
  add_cpp(md_.apis);

  size_t no_func = 0, inside = 0;
  for ( const auto &[ea, lw] : last_write_ )
  {
    func_t *pfn = get_func(ea);
    if ( pfn == nullptr )
      ++no_func;
    else if ( pfn->start_ea != ea )
      ++inside;
  }
  msg("[il2cpp] %zu function addresses: %zu without a function, %zu inside another function\n",
      last_write_.size(), no_func, inside);
}

void importer_t::process_il_methods(const std::vector<method_t> &v, const char *step, size_t &index)
{
  steps_.begin(step, v.size());
  for ( size_t i = 0; i < v.size(); ++i, ++index )
  {
    steps_.tick(i);
    const method_t &m = v[i];
    ea_t ea = ea_t(m.ea);
    const last_write_t &lw = last_write_.find(ea)->second;
    if ( lw.any == index )
    {
      set_name(ea, m.name);
      set_function_type(ea, m.signature);
    }
    if ( lw.il == index )
    {
      bool ok = set_function_comment(ea, m.comment);
      if ( !ok && lw.any != index )
      {
        // The type is applied by a later entry, but the function must exist for the
        // comment now (apply_tinfo creates it, as in the reference script).
        set_function_type(ea, m.signature);
        ok = set_function_comment(ea, m.comment);
      }
      if ( !ok )
        errors_.add("comment", ea, m.name, "no function at address");
    }
  }
}

void importer_t::process_cpp_functions(const std::vector<cpp_function_t> &v, const char *step, size_t &index, bool show_progress)
{
  steps_.begin(step, v.size());
  for ( size_t i = 0; i < v.size(); ++i, ++index )
  {
    if ( show_progress )
      steps_.tick(i);
    const cpp_function_t &f = v[i];
    ea_t ea = ea_t(f.ea);
    if ( last_write_.find(ea)->second.any != index )
      continue;
    set_name(ea, f.name);
    set_function_type(ea, f.signature);
  }
}

//--------------------------------------------------------------------------
void importer_t::process_string_literals()
{
  const auto &lits = md_.string_literals;
  if ( lits.empty() )
    return; // the reference script would raise IndexError here

  if ( !md_.string_literals_have_addresses )
  {
    steps_.begin("Processing string literals (pre-V19)", 0);
    qstring decl = "enum StringLiteralIndex {\n";
    for ( const string_literal_t &s : lits )
    {
      decl.append("  ");
      decl.append(s.name.data(), s.name.size());
      decl.append(",\n");
    }
    decl.append("};\n");
    parse_decls(nullptr, decl.c_str(), msg, 0);
    return;
  }

  steps_.begin("Processing string literals (V19+)", lits.size());
  if ( !opts_.fake_string_segment )
  {
    for ( size_t i = 0; i < lits.size(); ++i )
    {
      steps_.tick(i);
      ea_t ea = ea_t(lits[i].ea);
      set_data_type(ea, "struct String *");
      set_name(ea, lits[i].name);
      set_data_comment(ea, lits[i].value);
    }
    return;
  }

  // Write all strings with a single put_bytes() instead of one call per string.
  size_t total = 0;
  for ( const string_literal_t &s : lits )
    total += s.value.size() + 1;
  asize_t aligned = total + (4096 - (total % 4096));
  ea_t base = create_fake_segment(".fake_strings", aligned);

  qvector<uchar> blob;
  blob.resize(total);
  size_t off = 0;
  for ( const string_literal_t &s : lits )
  {
    memcpy(blob.begin() + off, s.value.data(), s.value.size());
    off += s.value.size();
    blob[off++] = 0;
  }
  put_bytes(base, blob.begin(), blob.size());

  std::vector<std::pair<ea_t, ea_t>> slots;
  slots.reserve(lits.size());
  ea_t cur = base;
  for ( size_t i = 0; i < lits.size(); ++i )
  {
    steps_.tick(i);
    size_t len = lits[i].value.size() + 1;
    if ( !create_strlit(cur, len, STRTYPE_C) )
      errors_.add("strlit", cur, lits[i].name, "create_strlit failed");
    slots.emplace_back(ea_t(lits[i].ea), cur);
    cur += len;
  }

  // Pointing each literal slot at its string with one put_qword() per slot is very slow on
  // large databases; batch them into a few large writes instead.
  write_pointers(slots);

  tinfo_t ptr_type;
  if ( !types_.build_data_type("const char* const", &ptr_type) )
    return;
  for ( size_t i = 0; i < lits.size(); ++i )
  {
    steps_.tick(i);
    set_type(ea_t(lits[i].ea), ptr_type, "const char* const");
  }
}

//--------------------------------------------------------------------------
void importer_t::write_pointers(std::vector<std::pair<ea_t, ea_t>> &slots)
{
  const size_t ptr_size = is_32bit_ ? 4 : 8;
  std::sort(slots.begin(), slots.end());

  // Group slots into windows with small gaps, read each window once, patch it in memory
  // and write back only the bytes that already have a value (plus the slots themselves),
  // so uninitialized ranges stay uninitialized.
  constexpr asize_t max_gap = 64 * 1024;
  qvector<uchar> buf;
  bytevec_t mask;
  for ( size_t i = 0; i < slots.size(); )
  {
    size_t j = i + 1;
    while ( j < slots.size() && slots[j].first < slots[j - 1].first + ptr_size + max_gap )
      ++j;
    ea_t start = slots[i].first;
    ea_t end = slots[j - 1].first + ptr_size;
    asize_t size = end - start;

    buf.resize(size);
    mask.resize((size + 7) / 8);
    memset(mask.begin(), 0, mask.size());
    if ( get_bytes(buf.begin(), size, start, GMB_READALL, mask.begin()) < 0 )
      memset(mask.begin(), 0, mask.size());
    for ( size_t k = i; k < j; ++k )
    {
      size_t off = slots[k].first - start;
      uint64 v = slots[k].second;
      for ( size_t b = 0; b < ptr_size; ++b )
      {
        buf[off + b] = uchar(v >> (8 * b)); // little-endian, as in the PE/ELF targets
        mask[(off + b) / 8] |= uchar(1 << ((off + b) % 8));
      }
    }
    // Emit maximal runs of bytes that have a value.
    for ( size_t off = 0; off < size; )
    {
      if ( (mask[off / 8] & (1 << (off % 8))) == 0 )
      {
        ++off;
        continue;
      }
      size_t run = off;
      while ( run < size && (mask[run / 8] & (1 << (run % 8))) != 0 )
        ++run;
      put_bytes(start + off, buf.begin() + off, run - off);
      off = run;
    }
    i = j;
  }
}

//--------------------------------------------------------------------------
void importer_t::process_typed_data(const std::vector<typed_data_t> &v, const char *step, const char *fixed_type)
{
  steps_.begin(step, v.size());
  for ( size_t i = 0; i < v.size(); ++i )
  {
    steps_.tick(i);
    const typed_data_t &d = v[i];
    ea_t ea = ea_t(d.ea);
    set_data_type(ea, fixed_type != nullptr ? std::string_view(fixed_type) : d.type);
    set_name(ea, d.name);
    if ( d.has_comment )
      set_data_comment(ea, d.comment);
  }
}

void importer_t::process_method_infos()
{
  const auto &v = md_.method_info_pointers;
  steps_.begin("Processing MethodInfo pointers", v.size());
  for ( size_t i = 0; i < v.size(); ++i )
  {
    steps_.tick(i);
    const method_info_t &m = v[i];
    ea_t ea = ea_t(m.ea);
    set_data_type(ea, "struct MethodInfo *");
    set_name(ea, m.name);
    set_data_comment(ea, m.comment);
    if ( m.has_method )
      add_dref(ea_t(m.method_ea), ea, dref_t(XREF_USER | dr_I));
  }
}

void importer_t::process_field_values(const std::vector<field_value_t> &v, const char *step)
{
  steps_.begin(step, v.size());
  for ( size_t i = 0; i < v.size(); ++i )
  {
    steps_.tick(i);
    ea_t ea = ea_t(v[i].ea);
    set_name(ea, v[i].name);
    set_data_comment(ea, v[i].value);
  }
}

void importer_t::process_arrays()
{
  steps_.begin("Processing IL2CPP array metadata", md_.array_metadata.size());
  for ( const array_t &a : md_.array_metadata )
  {
    ea_t ea = ea_t(a.ea);
    define_data_array(ea, a.type, a.count);
    set_name(ea, a.name);
  }
}

//--------------------------------------------------------------------------
void importer_t::process_folders()
{
  if ( opts_.folders == folder_mode_t::none || func_group_.empty() )
    return;

  dirtree_t *dt = get_std_dirtree(DIRTREE_FUNCS);
  if ( dt == nullptr )
    return;

  // Every folder path a group needs, including parents ("a", "a/b", "a/b/C").
  std::unordered_map<std::string_view, uint32> depth_of;
  depth_of.reserve(func_group_.size() / 4);
  for ( const auto &[ea, group] : func_group_ )
  {
    if ( depth_of.count(group) != 0 )
      continue;
    uint32 depth = 1;
    for ( size_t pos = group.find('/'); pos != std::string_view::npos; pos = group.find('/', pos + 1) )
    {
      if ( pos != 0 )
        depth_of.try_emplace(group.substr(0, pos), depth);
      ++depth;
    }
    depth_of.try_emplace(group, depth);
  }
  std::vector<std::pair<uint32, std::string_view>> dirs;
  dirs.reserve(depth_of.size());
  for ( const auto &[path, depth] : depth_of )
    dirs.emplace_back(depth, path);
  std::sort(dirs.begin(), dirs.end());

  // IDA's function tree holds at most 65535 folders. Create them breadth-first so that if
  // the budget runs out, only the deepest levels are missing; functions then land in the
  // deepest folder of their group that exists.
  steps_.begin("Creating function folders", dirs.size());
  dir_made_.clear();
  dir_made_.reserve(dirs.size());
  size_t skipped = 0;
  std::string_view last_created;
  for ( size_t i = 0; i < dirs.size(); ++i )
  {
    steps_.tick(i);
    std::string_view path = dirs[i].second;
    if ( skipped != 0 )
    {
      ++skipped;
      continue;
    }
    dterr_t err = dt->mkdir(cstr_(path));
    if ( err == DTE_OK )
    {
      dir_made_.insert(path);
      last_created = path;
    }
    else if ( err == DTE_ALREADY_EXISTS )
    {
      dir_made_.insert(path);
    }
    else if ( err == DTE_MAX_DIR )
    {
      ++skipped;
      // bulk_move() tries to create its destination first and fails on a full tree even
      // when the folder exists, so give one folder back.
      if ( !last_created.empty() && dt->rmdir(cstr_(last_created)) == DTE_OK )
      {
        dir_made_.erase(last_created);
        ++skipped;
      }
    }
    else
    {
      errors_.add("folder", BADADDR, path, dirtree_t::errstr(err));
    }
  }
  if ( skipped != 0 )
  {
    qstring detail;
    detail.sprnt("IDA's 65535-folder limit reached: %" FMT_Z " of %" FMT_Z " group folders not created; "
                 "their functions were placed in the nearest parent folder", skipped, dirs.size());
    msg("[il2cpp] %s\n", detail.c_str());
    errors_.add("folder_limit", BADADDR, "", detail.c_str());
  }

  move_root_functions_to_folders(dt);
}

//--------------------------------------------------------------------------
void importer_t::move_root_functions_to_folders(dirtree_t *dt)
{
  // Locating a function in the tree by name or inode scans the root folder linearly, and
  // with ~1M functions there that makes every move cost about a millisecond. Instead,
  // list the root once to learn each function's rank, then move by (folder, rank) cursor.
  // Going from the highest rank down, a move never changes the rank of the entries still
  // waiting, so no lookups are needed and removals happen near the end of the folder.
  ssize_t n = dt->get_dir_size(direntry_t::ROOTIDX);
  if ( n <= 0 )
    return;
  std::vector<std::pair<size_t, std::string_view>> moves;
  moves.reserve(size_t(n));
  for ( size_t rank = 0; rank < size_t(n); ++rank )
  {
    direntry_t de = dt->resolve_cursor(dirtree_cursor_t(direntry_t::ROOTIDX, rank));
    if ( !de.valid() || de.isdir )
      continue;
    auto p = func_group_.find(ea_t(de.idx));
    if ( p == func_group_.end() )
      continue;
    // Deepest existing folder on the group's path.
    std::string_view dst = p->second;
    while ( !dst.empty() && dir_made_.count(dst) == 0 )
    {
      size_t slash = dst.rfind('/');
      dst = slash == std::string_view::npos ? std::string_view() : dst.substr(0, slash);
    }
    if ( !dst.empty() )
      moves.emplace_back(rank, dst);
  }

  steps_.begin("Moving functions into folders", moves.size());
  dirtree_cursor_vec_t one;
  one.resize(1);
  qstring path;
  for ( size_t i = moves.size(); i-- > 0; )
  {
    steps_.tick(moves.size() - 1 - i);
    one[0] = dirtree_cursor_t(direntry_t::ROOTIDX, moves[i].first);
    path.qclear();
    path.append('/');
    path.append(moves[i].second.data(), moves[i].second.size());
    dterr_t err = dt->bulk_move(one, path.c_str());
    if ( err != DTE_OK )
      errors_.add("folder", BADADDR, moves[i].second, dirtree_t::errstr(err));
  }
}

//--------------------------------------------------------------------------
void importer_t::truncate_sections(size_t n)
{
  auto cut = [n](auto &v) { if ( v.size() > n ) v.resize(n); };
  cut(md_.function_addresses);
  cut(md_.method_definitions);
  cut(md_.constructed_generic_methods);
  cut(md_.custom_attributes_generators);
  cut(md_.method_invokers);
  cut(md_.string_literals);
  cut(md_.type_info_pointers);
  cut(md_.type_ref_pointers);
  cut(md_.method_info_pointers);
  cut(md_.fields);
  cut(md_.field_rvas);
}

//--------------------------------------------------------------------------
bool importer_t::run()
{
  try
  {
    if ( !errors_.open(opts_.error_log_path) )
      msg("[il2cpp] cannot open error log %s\n", opts_.error_log_path.c_str());
    steps_.begin("Running script prologue", 0);

    on_start();

    // The JSON is loaded after the header on purpose: parsing it only takes a second or
    // two, and keeping it out of memory while IDAClang runs lowers the peak footprint.
    import_header();

    if ( opts_.types_only )
    {
      steps_.begin("Running script epilogue", 0);
      on_finish();
      steps_.finish();
      errors_.summarize();
      result_.total_seconds = steps_.total();
      result_.failures = errors_.total();
      msg("[il2cpp] Took: %.2fs\n", result_.total_seconds);
      return true;
    }

    steps_.begin("Loading JSON metadata", 0);
    std::string json_error;
    if ( !load_metadata(opts_.json_path.c_str(), &md_, &json_error) )
    {
      result_.error = "Failed to load JSON metadata: " + json_error;
      msg("[il2cpp] %s\n", result_.error.c_str());
      on_finish();
      steps_.finish();
      return false;
    }
    if ( opts_.max_items_per_step != 0 )
      truncate_sections(opts_.max_items_per_step);

    process_function_boundaries();

    index_function_entries();
    if ( opts_.folders_first )
      process_folders();
    size_t index = 0;
    process_il_methods(md_.method_definitions, "Processing method definitions", index);
    process_il_methods(md_.constructed_generic_methods, "Processing constructed generic methods", index);
    process_cpp_functions(md_.custom_attributes_generators, "Processing custom attributes generators", index, true);
    process_cpp_functions(md_.method_invokers, "Processing Method.Invoke thunks", index, true);

    process_string_literals();

    process_typed_data(md_.type_info_pointers, "Processing Il2CppClass (TypeInfo) pointers", nullptr);
    process_typed_data(md_.type_ref_pointers, "Processing Il2CppType (TypeRef) pointers", "struct Il2CppType *");
    process_method_infos();
    process_field_values(md_.fields, "Processing FieldInfo pointers");
    process_field_values(md_.field_rvas, "Processing FieldRva pointers");

    // typeMetadata entries have no dotNetType, so no comment is set.
    process_typed_data(md_.type_metadata, "Processing IL2CPP type metadata", nullptr);
    process_cpp_functions(md_.function_metadata, "Processing IL2CPP function metadata", index, false);
    process_arrays();
    process_cpp_functions(md_.apis, "Processing IL2CPP API functions", index, false);

    if ( !opts_.folders_first )
    {
      process_folders();
    }
    else if ( opts_.folders != folder_mode_t::none && !func_group_.empty() )
    {
      // Functions created by apply_tinfo during the steps above start out in the root.
      if ( dirtree_t *dt = get_std_dirtree(DIRTREE_FUNCS) )
        move_root_functions_to_folders(dt);
    }

    steps_.begin("Running script epilogue", 0);
    on_finish();
    steps_.finish();

    const auto &st = types_.stats();
    errors_.summarize();
    msg("[il2cpp] function types applied at addresses without a function: %zu\n", funcs_created_by_type_);
    msg("[il2cpp] types: %zu fast, %zu via IDA parser, %zu failed", st.fast, st.fallback, st.failed);
    if ( st.validated != 0 )
      msg(", %zu validated, %zu mismatches", st.validated, st.mismatches);
    msg("\n");
  }
  catch ( const cancelled_t & )
  {
    result_.cancelled = true;
    on_finish();
    steps_.finish();
    msg("[il2cpp] Cancelled.\n");
  }
  result_.total_seconds = steps_.total();
  result_.failures = errors_.total();
  msg("[il2cpp] Took: %.2fs\n", result_.total_seconds);
  return !result_.cancelled;
}

} // namespace

//--------------------------------------------------------------------------
bool run_import(const options_t &opts, progress_t &progress, result_t *result)
{
  importer_t imp(opts, progress, *result);
  return imp.run();
}

} // namespace il2cpp
