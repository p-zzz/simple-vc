#pragma once
// A UDP socket "connected" to one server address.
//
// connect() on a UDP socket does not send anything. It fixes the peer, so
// send() needs no address and the operating system drops every datagram that
// does not come from that address and port (brief 3.4: ignore packets that
// are not from the server). It works the same on Linux and Windows.

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace net {

// One resolved server address, kept as raw sockaddr bytes so this header
// needs no socket headers.
struct Address {
    std::array<std::uint8_t, 128> raw{};   // a sockaddr_in or sockaddr_in6
    std::size_t len = 0;
    bool ipv6 = false;
    std::string text;                      // "1.2.3.4:24682" or "[::1]:24682"
};

// Every UDP address getaddrinfo gives for host and port, IPv4 first, then
// IPv6, each in the order getaddrinfo gave them, without duplicates.
// Empty (and error set) if the name cannot be resolved.
std::vector<Address> resolve(const std::string& host, std::uint16_t port, std::string& error);

// The ordering rule of resolve(), on its own so it can be tested.
void order_ipv4_first(std::vector<Address>& list);

class UdpSocket {
public:
    UdpSocket() = default;
    ~UdpSocket();
    UdpSocket(UdpSocket&& other) noexcept;
    UdpSocket& operator=(UdpSocket&& other) noexcept;
    UdpSocket(const UdpSocket&) = delete;
    UdpSocket& operator=(const UdpSocket&) = delete;

    // Opens a socket "connected" to this address. On failure returns false
    // and sets error (for example IPv6 on a machine without IPv6).
    bool open(const Address& address, std::string& error);
    bool is_open() const;
    void close();

    // Sends one datagram. False if the operating system refused it.
    bool send(std::span<const std::uint8_t> data);

    enum class Recv { got, timeout, error };
    // Waits up to timeout for one datagram and copies it into buf. A datagram
    // longer than buf is cut: give buf one byte more than the largest packet
    // you accept, so a cut one shows up as too long.
    Recv recv(std::span<std::uint8_t> buf, std::size_t& len, std::chrono::milliseconds timeout);

    // The server's address as text, for messages ("127.0.0.1:24682").
    const std::string& peer_text() const { return peer_text_; }

private:
#ifdef _WIN32
    using Handle = std::uintptr_t;   // SOCKET, without pulling in winsock2.h here
    static constexpr Handle invalid = ~Handle{0};
#else
    using Handle = int;
    static constexpr Handle invalid = -1;
#endif
    Handle fd_ = invalid;
    std::string peer_text_;
};

}   // namespace net
