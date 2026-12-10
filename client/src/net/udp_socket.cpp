#include "net/udp_socket.hpp"

#include <algorithm>
#include <cstring>
#include <utility>

#ifdef _WIN32
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <winsock2.h>
#  include <ws2tcpip.h>
#  include <mstcpip.h>
// SIO_UDP_CONNRESET is documented as _WSAIOW(IOC_VENDOR, 12), but not every
// Windows SDK defines it in the headers above. Define it ourselves if needed.
#  ifndef SIO_UDP_CONNRESET
#    define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)
#  endif
#else
#  include <arpa/inet.h>
#  include <cerrno>
#  include <netdb.h>
#  include <netinet/in.h>
#  include <poll.h>
#  include <sys/socket.h>
#  include <unistd.h>
#endif

namespace net {

namespace {

#ifdef _WIN32
// Winsock must be started once per process before any socket call.
struct WinsockInit {
    bool ok = false;
    WinsockInit() {
        WSADATA data;
        ok = WSAStartup(MAKEWORD(2, 2), &data) == 0;
    }
    ~WinsockInit() {
        if (ok) WSACleanup();
    }
};
bool winsock_ready() {
    static WinsockInit init;
    return init.ok;
}
using SockLen = int;
#else
using SockLen = socklen_t;
#endif

std::string address_text(const sockaddr* sa, SockLen len) {
    char host[NI_MAXHOST] = {};
    char port[NI_MAXSERV] = {};
    if (getnameinfo(sa, len, host, sizeof host, port, sizeof port, NI_NUMERICHOST | NI_NUMERICSERV) != 0) {
        return "?";
    }
    std::string h = host;
    if (h.find(':') != std::string::npos) h = "[" + h + "]";   // IPv6
    return h + ":" + port;
}

// "Connection refused" on a UDP socket only means an ICMP error came back
// for an earlier datagram (server not running yet, or restarting). It is not
// fatal: keep listening, the retry and timeout logic decides what to do.
bool is_icmp_noise() {
#ifdef _WIN32
    int e = WSAGetLastError();
    return e == WSAECONNRESET || e == WSAECONNREFUSED || e == WSAENETRESET;
#else
    return errno == ECONNREFUSED || errno == EINTR;
#endif
}

}   // namespace

UdpSocket::~UdpSocket() { close(); }

UdpSocket::UdpSocket(UdpSocket&& other) noexcept
    : fd_(std::exchange(other.fd_, invalid)), peer_text_(std::move(other.peer_text_)) {}

UdpSocket& UdpSocket::operator=(UdpSocket&& other) noexcept {
    if (this != &other) {
        close();
        fd_ = std::exchange(other.fd_, invalid);
        peer_text_ = std::move(other.peer_text_);
    }
    return *this;
}

bool UdpSocket::is_open() const { return fd_ != invalid; }

void UdpSocket::close() {
    if (fd_ == invalid) return;
#ifdef _WIN32
    closesocket(static_cast<SOCKET>(fd_));
#else
    ::close(fd_);
#endif
    fd_ = invalid;
}

static bool winsock_ok(std::string& error) {
#ifdef _WIN32
    if (!winsock_ready()) {
        error = "could not start Winsock";
        return false;
    }
#endif
    (void)error;
    return true;
}

void order_ipv4_first(std::vector<Address>& list) {
    std::stable_partition(list.begin(), list.end(), [](const Address& a) { return !a.ipv6; });
}

std::vector<Address> resolve(const std::string& host, std::uint16_t port, std::string& error) {
    std::vector<Address> out;
    if (!winsock_ok(error)) return out;
    addrinfo hints{};
    hints.ai_family   = AF_UNSPEC;   // IPv4 and IPv6, whatever the name gives
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_protocol = IPPROTO_UDP;
    addrinfo* list = nullptr;
    std::string port_text = std::to_string(port);
    int rc = getaddrinfo(host.c_str(), port_text.c_str(), &hints, &list);
    if (rc != 0) {
#ifdef _WIN32
        error = "cannot resolve " + host;
#else
        error = "cannot resolve " + host + ": " + gai_strerror(rc);
#endif
        return out;
    }
    for (addrinfo* ai = list; ai != nullptr; ai = ai->ai_next) {
        if (ai->ai_family != AF_INET && ai->ai_family != AF_INET6) continue;
        Address a;
        if (ai->ai_addrlen > a.raw.size()) continue;
        a.len = static_cast<std::size_t>(ai->ai_addrlen);
        std::memcpy(a.raw.data(), ai->ai_addr, a.len);
        a.ipv6 = ai->ai_family == AF_INET6;
        a.text = address_text(ai->ai_addr, static_cast<SockLen>(ai->ai_addrlen));
        bool dup = std::any_of(out.begin(), out.end(), [&](const Address& b) {
            return b.len == a.len && std::memcmp(b.raw.data(), a.raw.data(), a.len) == 0;
        });
        if (!dup) out.push_back(std::move(a));
    }
    freeaddrinfo(list);
    order_ipv4_first(out);
    if (out.empty()) error = "no IPv4 or IPv6 address for " + host;
    return out;
}

bool UdpSocket::open(const Address& address, std::string& error) {
    close();
    if (!winsock_ok(error)) return false;
    const auto* sa = reinterpret_cast<const sockaddr*>(address.raw.data());
    int family = address.ipv6 ? AF_INET6 : AF_INET;
#ifdef _WIN32
    SOCKET s = socket(family, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) {
        error = "cannot open a socket for " + address.text;
        return false;
    }
    if (connect(s, sa, static_cast<int>(address.len)) != 0) {
        closesocket(s);
        error = "cannot reach " + address.text;
        return false;
    }
    // Without this, an ICMP "port unreachable" makes later recv calls fail
    // with WSAECONNRESET on Windows.
    BOOL off = FALSE;
    DWORD ignored = 0;
    WSAIoctl(s, SIO_UDP_CONNRESET, &off, sizeof off, nullptr, 0, &ignored, nullptr, nullptr);
    fd_ = static_cast<Handle>(s);
#else
    int s = ::socket(family, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_UDP);
    if (s < 0) {
        error = "cannot open a socket for " + address.text;
        return false;
    }
    if (::connect(s, sa, static_cast<socklen_t>(address.len)) != 0) {
        ::close(s);
        error = "cannot reach " + address.text;   // for example: no IPv6 route
        return false;
    }
    fd_ = s;
#endif
    peer_text_ = address.text;
    return true;
}

bool UdpSocket::send(std::span<const std::uint8_t> data) {
    if (!is_open()) return false;
#ifdef _WIN32
    int n = ::send(static_cast<SOCKET>(fd_), reinterpret_cast<const char*>(data.data()),
                   static_cast<int>(data.size()), 0);
    return n == static_cast<int>(data.size());
#else
    // MSG_NOSIGNAL is not needed for UDP; a short send cannot happen for a datagram.
    ssize_t n = ::send(fd_, data.data(), data.size(), 0);
    return n == static_cast<ssize_t>(data.size());
#endif
}

UdpSocket::Recv UdpSocket::recv(std::span<std::uint8_t> buf, std::size_t& len, std::chrono::milliseconds timeout) {
    if (!is_open()) return Recv::error;
    int ms = timeout.count() < 0 ? 0 : static_cast<int>(timeout.count());
#ifdef _WIN32
    WSAPOLLFD p{};
    p.fd     = static_cast<SOCKET>(fd_);
    p.events = POLLRDNORM;
    int ready = WSAPoll(&p, 1, ms);
    if (ready == 0) return Recv::timeout;
    if (ready < 0) return Recv::error;
    int n = ::recv(static_cast<SOCKET>(fd_), reinterpret_cast<char*>(buf.data()), static_cast<int>(buf.size()), 0);
    if (n < 0) {
        // WSAEMSGSIZE: the datagram was longer than buf. Report it cut, so
        // the length check above us drops it.
        if (WSAGetLastError() == WSAEMSGSIZE) { len = buf.size(); return Recv::got; }
        return is_icmp_noise() ? Recv::timeout : Recv::error;
    }
#else
    pollfd p{};
    p.fd     = fd_;
    p.events = POLLIN;
    int ready = ::poll(&p, 1, ms);   // blocks: no busy loop
    if (ready == 0) return Recv::timeout;
    if (ready < 0) return errno == EINTR ? Recv::timeout : Recv::error;
    ssize_t n = ::recv(fd_, buf.data(), buf.size(), 0);
    if (n < 0) return is_icmp_noise() ? Recv::timeout : Recv::error;
#endif
    len = static_cast<std::size_t>(n);
    return Recv::got;
}

}   // namespace net
