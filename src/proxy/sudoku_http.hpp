#pragma once

#include <string>

#include "proxy/base.hpp"

namespace ms::proxy::sudoku {

class HttpMaskClient;
std::shared_ptr<HttpMaskClient> make_http_mask_client();

struct HttpMaskOptions {
    std::string mode;
    std::string path_root;
    std::string host;
    bool tls = false;
    std::shared_ptr<HttpMaskClient> client;  // shared by independent HTTP sessions for multiplex:auto
};

// Creates a raw Sudoku transport. For "auto" the caller attempts "stream"
// and then "poll", including the Sudoku handshake in each attempt.
StreamPtr open_http_mask(const HttpMaskOptions& mask, const std::string& server, std::uint16_t port,
                         const std::string& seed, const Opts& proxy_opts, Deadline dl);

}  // namespace ms::proxy::sudoku
