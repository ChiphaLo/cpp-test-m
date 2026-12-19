// TUIC's datagram and unidirectional relays share one packet format per
// protocol version. The optional UDP-over-stream relay uses sing UoT.
#pragma once

#include "proxy/quic.hpp"

namespace ms::proxy {

enum class TuicVersion : unsigned char { V4 = 4, V5 = 5 };
enum class TuicRelay { Native, Quic };

// One UDP association on an already authenticated QUIC session. max_payload
// limits the payload of each native packet, before the path MTU is applied.
PacketConnPtr tuic_packet(QuicPtr session, TuicVersion version, TuicRelay mode, std::size_t max_payload);

}  // namespace ms::proxy
