#pragma once

#include <memory>
#include <string_view>

#include "proxy/base.hpp"

namespace ms::proxy::sudoku {

class MuxSession;
using MuxSessionPtr = std::shared_ptr<MuxSession>;

// The carrier already completed the Sudoku handshake and sent KIP StartMux.
MuxSessionPtr start_mux_session(StreamPtr carrier);
bool mux_session_alive(const MuxSessionPtr& session);
StreamPtr open_mux_stream(const MuxSessionPtr& session, std::string_view destination, Deadline dl);

}  // namespace ms::proxy::sudoku
