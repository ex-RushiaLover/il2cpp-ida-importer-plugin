#include <chrono>
#include <cstring>

#include <pro.h>
#include <ida.hpp>
#include <idp.hpp>
#include <diskio.hpp>
#include <kernwin.hpp>
#include <loader.hpp>
#include <nalt.hpp>
#include <registry.hpp>

#include "core/importer.hpp"

namespace {

constexpr const char *PLUGIN_NAME    = "IL2CPP Importer";
constexpr const char *PLUGIN_HOTKEY  = "Ctrl-Shift-I";
constexpr const char *PLUGIN_COMMENT = "Apply Il2CppInspector il2cpp.json / il2cpp.h metadata";

constexpr const char *REG_SUBKEY  = "il2cpp_importer";
constexpr const char *REG_JSON    = "json_path";
constexpr const char *REG_HEADER  = "header_path";
constexpr const char *REG_OPTIONS = "options";
constexpr const char *REG_PARSER  = "parser";
constexpr const char *REG_ERRLOG  = "error_log_path";

enum : ushort
{
  OPT_HEADER  = 1 << 0,
  OPT_FOLDERS = 1 << 1,
  OPT_STRINGS = 1 << 2,
  OPT_ERRLOG  = 1 << 3,
};

//--------------------------------------------------------------------------
class waitbox_progress_t : public il2cpp::progress_t
{
public:
  waitbox_progress_t()
  {
    show_wait_box("Running IL2CPP importer");
    start_ = std::chrono::steady_clock::now();
  }

  ~waitbox_progress_t() override
  {
    hide_wait_box();
  }

  void step(const char *name, size_t total) override
  {
    step_ = name;
    total_ = total;
    step_start_ = std::chrono::steady_clock::now();
    refresh(0, true);
  }

  bool update(size_t done) override
  {
    refresh(done, false);
    return !user_cancelled();
  }

private:
  void refresh(size_t done, bool force)
  {
    auto now = std::chrono::steady_clock::now();
    if ( !force && now - last_ < std::chrono::milliseconds(500) )
      return;
    last_ = now;
    double step_s = std::chrono::duration<double>(now - step_start_).count();
    double total_s = std::chrono::duration<double>(now - start_).count();
    qstring text;
    text.sprnt("Running IL2CPP importer\n"
               "Current step: %s\n"
               "Progress: %" FMT_Z "/%" FMT_Z "\n"
               "Elapsed: %.1fs (%.1fs total)",
               step_.c_str(), done, total_, step_s, total_s);
    replace_wait_box("%s", text.c_str());
  }

  qstring step_;
  size_t total_ = 0;
  std::chrono::steady_clock::time_point start_, step_start_, last_;
};

//--------------------------------------------------------------------------
// Default to il2cpp.json / il2cpp.h next to the input binary or the database.
void guess_path(qstring *out, const char *filename)
{
  for ( int i = 0; i < 2; ++i )
  {
    char dir[QMAXPATH];
    const char *src = i == 0 ? get_path(PATH_TYPE_IDB) : get_path(PATH_TYPE_CMD);
    if ( src == nullptr || *src == '\0' || qdirname(dir, sizeof(dir), src) == false )
      continue;
    char path[QMAXPATH];
    qmakepath(path, sizeof(path), dir, filename, nullptr);
    if ( qfileexist(path) )
    {
      *out = path;
      return;
    }
  }
}

bool ask_options(il2cpp::options_t *opts)
{
  qstring json, header;
  if ( !reg_read_string(&json, REG_JSON, REG_SUBKEY) || !qfileexist(json.c_str()) )
    guess_path(&json, "il2cpp.json");
  if ( !reg_read_string(&header, REG_HEADER, REG_SUBKEY) || !qfileexist(header.c_str()) )
    guess_path(&header, "il2cpp.h");

  qstring errlog;
  if ( !reg_read_string(&errlog, REG_ERRLOG, REG_SUBKEY) || errlog.empty() )
  {
    // Default: il2cpp_import_errors.tsv next to the database.
    char dir[QMAXPATH];
    const char *idb = get_path(PATH_TYPE_IDB);
    if ( idb != nullptr && *idb != '\0' && qdirname(dir, sizeof(dir), idb) )
    {
      char path[QMAXPATH];
      qmakepath(path, sizeof(path), dir, "il2cpp_import_errors.tsv", nullptr);
      errlog = path;
    }
  }

  ushort flags = ushort(reg_read_int(REG_OPTIONS, OPT_HEADER | OPT_FOLDERS | OPT_STRINGS | OPT_ERRLOG, REG_SUBKEY));
  int parser = reg_read_int(REG_PARSER, 0, REG_SUBKEY);

  char json_buf[QMAXPATH];
  char header_buf[QMAXPATH];
  char errlog_buf[QMAXPATH];
  qstrncpy(json_buf, json.c_str(), sizeof(json_buf));
  qstrncpy(header_buf, header.c_str(), sizeof(header_buf));
  qstrncpy(errlog_buf, errlog.c_str(), sizeof(errlog_buf));

  qstrvec_t parsers;
  parsers.push_back("IDAClang (like the reference script)");
  parsers.push_back("Built-in C parser");

  static const char form[] =
    "STARTITEM 0\n"
    "BUTTON YES* Import\n"
    "IL2CPP Importer\n"
    "\n"
    "<il2cpp.~j~son:f:1:64::>\n"
    "<il2cpp.~h~   :f:1:64::>\n"
    "<~E~rror log  :q:1:64::>\n"
    "\n"
    "<~I~mport il2cpp.h types:C>\n"
    "<Group functions into ~f~olders:C>\n"
    "<Create .fake_~s~trings segment for string literals:C>\n"
    "<~W~rite failures to the error log:C>>\n"
    "<Header ~p~arser:b::40::>\n";

  qstring errlog_q = errlog_buf;
  if ( ask_form(form, json_buf, header_buf, &errlog_q, &flags, &parsers, &parser) != ASKBTN_YES )
    return false;

  if ( !qfileexist(json_buf) )
  {
    warning("il2cpp.json not found:\n%s", json_buf);
    return false;
  }
  if ( (flags & OPT_HEADER) != 0 && !qfileexist(header_buf) )
  {
    warning("il2cpp.h not found:\n%s", header_buf);
    return false;
  }

  reg_write_string(REG_JSON, json_buf, REG_SUBKEY);
  reg_write_string(REG_HEADER, header_buf, REG_SUBKEY);
  reg_write_int(REG_OPTIONS, flags, REG_SUBKEY);
  reg_write_int(REG_PARSER, parser, REG_SUBKEY);
  reg_write_string(REG_ERRLOG, errlog_q.c_str(), REG_SUBKEY);

  opts->json_path = json_buf;
  opts->header_path = header_buf;
  if ( (flags & OPT_HEADER) == 0 )
    opts->header_parser = il2cpp::header_parser_t::none;
  else
    opts->header_parser = parser == 1 ? il2cpp::header_parser_t::legacy : il2cpp::header_parser_t::clang;
  opts->folders = (flags & OPT_FOLDERS) != 0 ? il2cpp::folder_mode_t::bulk : il2cpp::folder_mode_t::none;
  opts->fake_string_segment = (flags & OPT_STRINGS) != 0;
  if ( (flags & OPT_ERRLOG) != 0 )
    opts->error_log_path = errlog_q.c_str();
  return true;
}

//--------------------------------------------------------------------------
struct plugin_ctx_t : public plugmod_t
{
  bool idaapi run(size_t) override
  {
    il2cpp::options_t opts;
    if ( !ask_options(&opts) )
      return true;

    il2cpp::result_t result;
    {
      waitbox_progress_t progress;
      il2cpp::run_import(opts, progress, &result);
    }

    if ( !result.error.empty() )
      warning("IL2CPP import failed:\n%s", result.error.c_str());
    else if ( !result.cancelled && result.failures != 0 && !opts.error_log_path.empty() )
      info("IL2CPP import finished in %.1f seconds.\n\n%" FMT_Z " operation(s) failed, see:\n%s",
           result.total_seconds, result.failures, opts.error_log_path.c_str());
    else if ( !result.cancelled )
      info("IL2CPP import finished in %.1f seconds.", result.total_seconds);
    return true;
  }
};

//--------------------------------------------------------------------------
plugmod_t *idaapi init()
{
  return new plugin_ctx_t;
}

} // namespace

//--------------------------------------------------------------------------
plugin_t PLUGIN =
{
  IDP_INTERFACE_VERSION,
  PLUGIN_MULTI,         // one plugmod_t instance per open database
  init,
  nullptr,              // term: unused with PLUGIN_MULTI
  nullptr,              // run: unused with PLUGIN_MULTI
  PLUGIN_COMMENT,
  nullptr,              // multiline help
  PLUGIN_NAME,          // Edit > Plugins menu entry
  PLUGIN_HOTKEY,
};
