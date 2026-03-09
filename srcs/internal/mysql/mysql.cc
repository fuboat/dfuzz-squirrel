#include "mysql.h"

#include <algorithm>
#include <cassert>
#include <chrono>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

#include "absl/strings/str_format.h"
#include "ast.h"
#include "define.h"
#include "mutator.h"
#include "utils.h"

namespace {

bool squirrel_diag_enabled() {
  static const bool enabled = []() {
    const char *value = getenv("SQLSIM_SQUIRREL_DIAG");
    return value != nullptr && value[0] != '\0' && std::string(value) != "0";
  }();
  return enabled;
}

uint64_t ns_since(const std::chrono::steady_clock::time_point &start) {
  return std::chrono::duration_cast<std::chrono::nanoseconds>(
             std::chrono::steady_clock::now() - start)
      .count();
}

void log_squirrel_diag(const std::string &message) {
  std::cerr << "[sqlsim_squirrel_diag] " << message << std::endl;
}

}  // namespace

MySQLDB *create_mysql(unsigned int seed) { return new MySQLDB(seed); }

MySQLDB::MySQLDB(unsigned int seed) {
  mutator_ = std::make_unique<Mutator>(seed);
}

bool MySQLDB::initialize(YAML::Node config) {
  const std::string init_lib_path = config["init_lib"].as<std::string>();
  std::string data_lib = config["data_lib"].as<std::string>();
  std::vector<std::string> file_list =
      get_all_files_in_dir(init_lib_path.c_str());
  std::sort(file_list.begin(), file_list.end());
  for (auto &f : file_list) {
    mutator_->init(absl::StrFormat("%s/%s", init_lib_path, f));
  }
  mutator_->init_data_library(data_lib);
  return true;
}

bool MySQLDB::save_interesting_query(const std::string &query) {
  auto total_start = std::chrono::steady_clock::now();
  bool parse_ok = false;
  bool strip_parse_ok = false;
  bool added_to_library = false;
  if (Program *program = parser(query)) {
    parse_ok = true;
    std::vector<IR *> ir_set;
    IR *ir = program->translate(ir_set);
    ir_set.clear();
    mutator_->extract_struct(ir);
    string strip_sql = ir->to_string();
    auto p_strip_sql = parser(strip_sql);
    if (p_strip_sql) {
      strip_parse_ok = true;
      auto root_ir = p_strip_sql->translate(ir_set);
      p_strip_sql->deep_delete();
      mutator_->add_ir_to_library(root_ir);
      added_to_library = true;
      deep_delete(root_ir);
    }
    if (squirrel_diag_enabled()) {
      log_squirrel_diag(absl::StrFormat(
          "event=queue_new_entry bytes=%d parse_ok=%d strip_parse_ok=%d added=%d total_ns=%llu ir_library_entries=%llu global_hash_entries=%llu",
          static_cast<int>(query.size()), parse_ok ? 1 : 0,
          strip_parse_ok ? 1 : 0, added_to_library ? 1 : 0,
          static_cast<unsigned long long>(ns_since(total_start)),
          static_cast<unsigned long long>(mutator_->total_ir_library_entries()),
          static_cast<unsigned long long>(mutator_->total_global_hash_entries())));
    }
    return true;
  }
  if (squirrel_diag_enabled()) {
    log_squirrel_diag(absl::StrFormat(
        "event=queue_new_entry bytes=%d parse_ok=0 strip_parse_ok=0 added=0 total_ns=%llu ir_library_entries=%llu global_hash_entries=%llu",
        static_cast<int>(query.size()),
        static_cast<unsigned long long>(ns_since(total_start)),
        static_cast<unsigned long long>(mutator_->total_ir_library_entries()),
        static_cast<unsigned long long>(mutator_->total_global_hash_entries())));
  }
  return false;
}

size_t MySQLDB::validate_all(std::vector<IR *> &ir_set,
                             const std::vector<std::string> &serialized_sqls) {
  assert(ir_set.size() == serialized_sqls.size());
  for (size_t i = 0; i < ir_set.size(); ++i) {
    IR *&ir = ir_set[i];
    bool result = mutator_->validate(ir, serialized_sqls[i]);
    if (!result) {
      continue;
    }
    std::string validated_ir = ir->to_string();
    validated_test_cases_.push(std::move(validated_ir));
  }
  return validated_test_cases_.size();
}

bool MySQLDB::has_mutated_test_cases() {
  return !validated_test_cases_.empty();
}

size_t MySQLDB::mutate(const std::string &query) {
  auto total_start = std::chrono::steady_clock::now();
  auto parse_start = total_start;
  std::vector<IR *> ir_set, mutated_tree;
  std::vector<std::string> serialized_candidates;
  mutator_->reset_diag_stats();
  Program *program_root = parser(query.c_str());
  if (program_root == nullptr) {
    if (squirrel_diag_enabled()) {
      log_squirrel_diag(absl::StrFormat(
          "event=fuzz_count bytes=%d parse_ok=0 translate_ok=0 ir_nodes=0 raw_candidates=0 unique_candidates=0 validate_calls=0 validate_success=0 fix_calls=0 fix_success=0 parse_translate_ns=%llu mutate_all_ns=0 validate_all_wall_ns=0 validate_ns=0 fix_ns=0 validated_outputs=0 total_ns=%llu ir_library_entries=%llu global_hash_entries=%llu",
          static_cast<int>(query.size()),
          static_cast<unsigned long long>(ns_since(parse_start)),
          static_cast<unsigned long long>(ns_since(total_start)),
          static_cast<unsigned long long>(mutator_->total_ir_library_entries()),
          static_cast<unsigned long long>(mutator_->total_global_hash_entries())));
    }
    return 0;
  }

  // TODO: Remove this uncessary try.
  // Or we will have exception from the parser?
  try {
    program_root->translate(ir_set);
  } catch (...) {
    for (auto ir : ir_set) {
      delete ir;
    }
    program_root->deep_delete();
  }
  program_root->deep_delete();
  const auto parse_translate_ns = ns_since(parse_start);

  mutated_tree = mutator_->mutate_all(ir_set, &serialized_candidates);
  deep_delete(ir_set[ir_set.size() - 1]);

  auto validate_start = std::chrono::steady_clock::now();
  size_t validated_ir_size = validate_all(mutated_tree, serialized_candidates);
  const auto validate_all_wall_ns = ns_since(validate_start);
  for (auto ir : mutated_tree) {
    deep_delete(ir);
  }

  if (squirrel_diag_enabled()) {
    const auto &diag = mutator_->diag_stats();
    log_squirrel_diag(absl::StrFormat(
        "event=fuzz_count bytes=%d parse_ok=1 translate_ok=1 ir_nodes=%d raw_candidates=%llu unique_candidates=%llu validate_calls=%llu validate_success=%llu fix_calls=%llu fix_success=%llu parse_translate_ns=%llu mutate_all_ns=%llu validate_all_wall_ns=%llu validate_ns=%llu fix_ns=%llu validated_outputs=%llu total_ns=%llu ir_library_entries=%llu global_hash_entries=%llu",
        static_cast<int>(query.size()), static_cast<int>(ir_set.size()),
        static_cast<unsigned long long>(diag.mutate_all_raw_candidates),
        static_cast<unsigned long long>(diag.mutate_all_unique_candidates),
        static_cast<unsigned long long>(diag.validate_calls),
        static_cast<unsigned long long>(diag.validate_success),
        static_cast<unsigned long long>(diag.fix_calls),
        static_cast<unsigned long long>(diag.fix_success),
        static_cast<unsigned long long>(parse_translate_ns),
        static_cast<unsigned long long>(diag.time_mutate_all_ns),
        static_cast<unsigned long long>(validate_all_wall_ns),
        static_cast<unsigned long long>(diag.time_validate_ns),
        static_cast<unsigned long long>(diag.time_fix_ns),
        static_cast<unsigned long long>(validated_ir_size),
        static_cast<unsigned long long>(ns_since(total_start)),
        static_cast<unsigned long long>(mutator_->total_ir_library_entries()),
        static_cast<unsigned long long>(mutator_->total_global_hash_entries())));
  }

  return validated_ir_size;
}

std::string MySQLDB::get_next_mutated_query() {
  assert(has_mutated_test_cases());
  auto result = validated_test_cases_.top();
  validated_test_cases_.pop();
  return result;
}
