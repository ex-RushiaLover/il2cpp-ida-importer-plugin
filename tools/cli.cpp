// Headless importer built on idalib: applies il2cpp.json/il2cpp.h to a database without
// the IDA UI. Useful for batch processing and for benchmarking the importer.

#define USE_STANDARD_FILE_FUNCTIONS

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <pro.h>
#include <ida.hpp>
#include <idalib.hpp>
#include <kernwin.hpp>
#include <bytes.hpp>
#include <dirtree.hpp>
#include <funcs.hpp>
#include <name.hpp>
#include <nalt.hpp>
#include <segment.hpp>
#include <typeinf.hpp>
#include <vector>
#include <idp.hpp>
#include <idacfg.hpp>

#include "core/importer.hpp"

namespace
{

class console_progress_t : public il2cpp::progress_t
{
public:
  void step(const char *name, size_t total) override
  {
    total_ = total;
    last_ = std::chrono::steady_clock::now();
  }

  bool update(size_t done) override
  {
    auto now = std::chrono::steady_clock::now();
    if ( now - last_ >= std::chrono::seconds(5) && total_ != 0 )
    {
      last_ = now;
      std::printf("[il2cpp]   %zu/%zu (%.1f%%)\n", done, total_, 100.0 * done / total_);
      std::fflush(stdout);
    }
    return true;
  }

private:
  size_t total_ = 0;
  std::chrono::steady_clock::time_point last_;
};

void usage(const char *argv0)
{
  std::fprintf(stderr,
    "Usage: %s <database|binary> --json il2cpp.json [options]\n"
    "  --header PATH        il2cpp.h to import first\n"
    "  --parser P           clang (default) | legacy | none\n"
    "  --folders M          bulk (default) | none\n"
    "  --folders-last       group functions into folders after naming them (default: before)\n"
    "  --apply-func-types   use apply_tinfo for function types like the script (slow)\n"
    "  --types-only         only import il2cpp.h\n"
    "  --no-fake-strings    comment string literals instead of creating .fake_strings\n"
    "  --validate N         cross-check every Nth fast-built type with IDA's parser\n"
    "  --error-log PATH     write every failed operation to PATH\n"
    "  --ops MASK           only perform these operations: 1=names 2=types 4=comments (profiling)\n"
    "  --config DIRECTIVE   process an ida.cfg directive before importing (e.g. UNDO_DEPTH=0)\n"
    "  --probe EA           describe the item at EA and exit (repeatable)\n"
    "  --limit N            only process the first N entries of each section (testing)\n"
    "  --save               save the database when done (default: discard changes)\n"
    "  --auto               run auto-analysis after opening (new databases)\n",
    argv0);
}

} // namespace

int main(int argc, char *argv[])
{
  il2cpp::options_t opts;
  const char *input = nullptr;
  bool save = false;
  bool run_auto = false;
  const char *config = nullptr;
  std::vector<ea_t> probes;

  for ( int i = 1; i < argc; ++i )
  {
    const char *a = argv[i];
    auto next = [&]() -> const char *
    {
      if ( i + 1 >= argc )
      {
        usage(argv[0]);
        std::exit(2);
      }
      return argv[++i];
    };
    if ( !std::strcmp(a, "--json") )                 opts.json_path = next();
    else if ( !std::strcmp(a, "--header") )          opts.header_path = next();
    else if ( !std::strcmp(a, "--save") )            save = true;
    else if ( !std::strcmp(a, "--auto") )            run_auto = true;
    else if ( !std::strcmp(a, "--no-fake-strings") ) opts.fake_string_segment = false;
    else if ( !std::strcmp(a, "--types-only") )      opts.types_only = true;
    else if ( !std::strcmp(a, "--folders-last") )    opts.folders_first = false;
    else if ( !std::strcmp(a, "--apply-func-types") ) opts.fast_function_types = false;
    else if ( !std::strcmp(a, "--validate") )        opts.validate_types_every = std::strtoull(next(), nullptr, 10);
    else if ( !std::strcmp(a, "--ops") )             opts.ops_mask = unsigned(std::strtoul(next(), nullptr, 0));
    else if ( !std::strcmp(a, "--error-log") )       opts.error_log_path = next();
    else if ( !std::strcmp(a, "--config") )          config = next();
    else if ( !std::strcmp(a, "--probe") )           probes.push_back(ea_t(std::strtoull(next(), nullptr, 0)));
    else if ( !std::strcmp(a, "--limit") )           opts.max_items_per_step = std::strtoull(next(), nullptr, 10);
    else if ( !std::strcmp(a, "--parser") )
    {
      const char *p = next();
      if ( !std::strcmp(p, "clang") )       opts.header_parser = il2cpp::header_parser_t::clang;
      else if ( !std::strcmp(p, "legacy") ) opts.header_parser = il2cpp::header_parser_t::legacy;
      else if ( !std::strcmp(p, "none") )   opts.header_parser = il2cpp::header_parser_t::none;
      else { usage(argv[0]); return 2; }
    }
    else if ( !std::strcmp(a, "--folders") )
    {
      const char *m = next();
      if ( !std::strcmp(m, "bulk") )        opts.folders = il2cpp::folder_mode_t::bulk;
      else if ( !std::strcmp(m, "none") )   opts.folders = il2cpp::folder_mode_t::none;
      else { usage(argv[0]); return 2; }
    }
    else if ( a[0] == '-' ) { usage(argv[0]); return 2; }
    else input = a;
  }
  if ( input == nullptr || (opts.json_path.empty() && probes.empty() && !opts.types_only) )
  {
    usage(argv[0]);
    return 2;
  }

  std::setvbuf(stdout, nullptr, _IOLBF, 0);

  if ( init_library() != 0 )
  {
    std::fprintf(stderr, "init_library failed\n");
    return 1;
  }
  enable_console_messages(true);

  auto t0 = std::chrono::steady_clock::now();
  if ( open_database(input, run_auto) != 0 )
  {
    std::fprintf(stderr, "failed to open %s\n", input);
    return 1;
  }
  double open_s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
  std::printf("[cli] opened database in %.2fs\n", open_s);

  if ( config != nullptr )
    process_config_directive(config);


  auto run_probes = [&]
  {
    // Describe the item at each address and exit (debugging aid).
    for ( ea_t ea : probes )
    {
      ea_t head = get_item_head(ea);
      qstring name, type, seg;
      get_name(&name, head);
      tinfo_t tif;
      if ( get_tinfo(&tif, head) )
        tif.print(&type);
      segment_t *s = getseg(ea);
      if ( s != nullptr )
        get_segm_name(&seg, s);
      qstring folder;
      if ( dirtree_t *dt = get_std_dirtree(DIRTREE_FUNCS); dt != nullptr && get_func(ea) != nullptr )
      {
        dirtree_cursor_t c;
        if ( dirtree_find_entry(&c, dt, direntry_t(get_func(ea)->start_ea, false)) == DTE_OK )
          folder = dt->get_abspath(c);
      }
      std::printf("0x%llx: seg=%s flags=%llx head=0x%llx size=0x%llx name=%s type=%s func=%s path=%s\n",
                  uint64(ea), seg.c_str(), uint64(get_flags(ea)), uint64(head),
                  uint64(get_item_size(head)), name.c_str(), type.c_str(),
                  get_func(ea) != nullptr ? "yes" : "no", folder.c_str());
    }
  };

  if ( opts.json_path.empty() && !opts.types_only )
  {
    run_probes();
    close_database(false);
    return 0;
  }

  console_progress_t progress;
  il2cpp::result_t result;
  bool ok = il2cpp::run_import(opts, progress, &result);
  run_probes();

  std::printf("\n[cli] step timings:\n");
  for ( const auto &t : result.timings )
    std::printf("  %9.2fs  %10zu  %s\n", t.seconds, t.items, t.name.c_str());
  std::printf("  %9.2fs  total\n", result.total_seconds);

  t0 = std::chrono::steady_clock::now();
  close_database(save && ok);
  double close_s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
  std::printf("[cli] closed database (%s) in %.2fs\n", save && ok ? "saved" : "discarded", close_s);
  return ok ? 0 : 1;
}
