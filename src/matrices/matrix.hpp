// Matrices: the values reported per node (service/matrices).
//
// A matrix names the macro it reads (macro_job) and copies its values out
// of that macro (extract). Its payload is the jsoniter encoding of the
// matrix struct; a non-finite float makes jsoniter fail, which upstream
// reports as an empty payload.
#pragma once

#include <map>
#include <memory>
#include <string>
#include <vector>

#include "core/json.hpp"
#include "macros/macro.hpp"
#include "protocol/request.hpp"
#include "protocol/response.hpp"

namespace ms::matrices {

class Matrix {
public:
    virtual ~Matrix() = default;
    virtual std::string type() const = 0;
    virtual std::string macro_job() const = 0;
    virtual void extract(const protocol::MatrixEntry& entry, const macros::Macro& macro) = 0;
    // `go_names`: field names as goja shows Go structs to scripts (differs
    // from the JSON tags only for GeoInfo). Returns false when a float is
    // not finite.
    virtual bool write(json::Writer& w, bool go_names) const = 0;

    // utils.ToJSON(m)
    std::string to_json() const;
    // The value handed to matrice_formatter(matrix) in scripts.
    std::string script_view() const;
};
using MatrixPtr = std::shared_ptr<Matrix>;

// matrices.Find: a fresh matrix or the Invalid matrix.
MatrixPtr find(const std::string& type);

// interfaces.SlaveRequestMatrixType.Valid()
bool valid_type(const std::string& type);

// FindBatchFromEntry: TEST_SCRIPT entries whose script declares
// MS_MATRIX_ENTRY = {name, params} are mapped to that matrix and recorded
// in `extras` under the script ID.
std::vector<MatrixPtr> find_batch_from_entry(const std::vector<protocol::MatrixEntry>& entries,
                                             const std::vector<protocol::Script>& scripts,
                                             std::map<std::string, protocol::MatrixEntry>& extras);

// ExtractMacrosFromMatrices: distinct macro jobs (first-seen order), minus
// the invalid ones.
std::vector<std::string> extract_macros(const std::vector<MatrixPtr>& ms);

// ExecExtraMatriceExtract
bool exec_extra_matrix_extract(const std::string& script, protocol::MatrixEntry& out);

void write_geo_info(json::Writer& w, const macros::GeoInfo& g, bool go_names);
void write_multi_stacks(json::Writer& w, const macros::MultiStacks& s, bool go_names);

}  // namespace ms::matrices
